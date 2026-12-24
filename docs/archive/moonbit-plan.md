# mbw — MoonBit Bitwarden headless SSH-agent 実装計画(macOS 専用)

> 初期計画の記録。現行の要件と受け入れ条件は [AGENTS.md](../../AGENTS.md) を参照してください。

作成日: 2026-11-28(名前 mbw 確定 / **ターゲットは macOS(darwin)専用** / Touch ID unlock を主 unlock UX として統合)
入力: `features-matrix.md`(機能要求)/ `agent-ux.md`(UX 設計)/ 本調査

> この Linux VM は開発・検証の作業場としてのみ使う(コードは Linux でもコンパイル・単体テスト可能)。**成果物のターゲットは Mac のみ。**

---

## 1. 言語機能インベントリ(2026-11 時点・MoonBit 1.0 RC)

| 機能 | 状態 | mbw での使い所 |
|---|---|---|
| async 関数 / await | 安定(core 収録、`pub async fn`) | 全 IO・エージェントサーバー |
| エラー処理(raise / try) | 安定 | IO・プロトコル層 |
| trait / impl | 安定 | ストリーム抽象 |
| derive 属性 | 安定 | 設定・データ型 |
| C FFI(`extern "c"`、`#borrow`、native_stub) | 安定 | UDS 用の小 C stub |
| マルチターゲット | 安定 | **native のみ・darwin ビルド** |
| パッケージ(moon.mod / moon.pkg / mooncakes) | 安定 | 依存管理 |
| テスト(moon test / quickcheck / coverage) | コア収録 | 単体・プロパティテスト |
| 1.0 GA | 2027-02-18 予定 | RC で開始、GA で追従 |

**注意**: `moonbitlang/async`(旧)→ `moonbitlang/core/async` 統合移行中。新規は core/async 直利用が公式推奨。core/async は macOS(kqueue)対応。**mcpx の flake が既に aarch64-darwin ビルドを実証**(moonbit-overlay)。

## 2. 標準ライブラリ(moonbitlang/core)で賄えるもの

| core パッケージ | 用途 |
|---|---|
| `core/async`(root, types, io) | タスク・構造化並行・ストリーム |
| `core/async/socket` | TCP/UDP(HTTPS の基盤) |
| `core/async/tls` | TLS(OpenSSL 経由 — **darwin での libssl 前提は T13 で検証**、必要なら openssl wrap) |
| `core/async/http` | HTTP/1.1 クライアント(Bitwarden REST) |
| `core/async/raw_fd` | **任意 fd を RawFdStream 化**(UDS の核) |
| `core/async/fs` / **process** / signal | 設定・キャッシュ・**SE ヘルパー子プロセス**・デーモン制御 |
| `core/json` | vault JSON・設定ファイル |
| `core/encoding/{base64,hex}` | EncString 復号 |
| `core/argparse` | CLI |
| `core/quickcheck` / `core/test` | コーデックのプロパティテスト |

## 3. ライブラリ選定(必要最小限)

### 採用(外部 2 件 + 自前 C stub + Swift ヘルパー)

| 選択 | 役割 | 理由 |
|---|---|---|
| **moonbitstack/mooncrypt** | Argon2id / PBKDF2 / HMAC-SHA256 / AES-CBC / RSA-OAEP / **ECDH P-256 + HKDF + AES-GCM**(Touch ID ラップ) / Ed25519 / RSA-SHA2 署名 | Wycheproof・ACVP 検証済み・dudect 測定実施。ECIES まで含め追加依存ゼロ |
| **moonbitstack/moonseed** | randomness Source | mooncrypt 設計上必須 |
| **自前 C stub(~40行)** | `mb_uds_listen/accept/connect` | core/async は UDS 非対応(#652)。raw_fd の RawFdStream が任意 fd をストリーム化。**SO_PEERCRED は Linux 専用で macOS に存在しない → 当初の peer 識別は断念(下記)** |
| **Swift ヘルパー(~100行)** | Secure Enclave 鍵生成/EC 操作(LAContext + kSecAccessControlBiometryCurrentSet) | SE 秘密鍵操作は Swift/Obj-C API 専用。rbw PR #374 と同じ子プロセス方式 |

### 棄却

| 候補 | 棄却理由 |
|---|---|
| oboard/mio(HTTP) | core/async/http で足りる |
| moonbit_openssh vendoring | wire コーデックは自前(数百行・テスト容易) |
| TOML パーサ | 設定は JSON(core/json) |
| CLI フレームワーク | core/argparse で十分 |
| moonbit-community/native | raw_fd + 直接 extern "c" で足りる |
| Keychain への秘密永続保存 | セッションスコープ SE モデル(rbw #374)の方が安全 |

## 4. Touch ID unlock(主 unlock UX)

rbw PR #374「session-scoped Touch ID unlock」の設計を採用:

1. セッション初回: master password(env/file/stdin)で unlock
2. エフェメラル SE P-256 鍵を生成(BiometryCurrentSet = 操作毎に Touch ID・非エクスポート・非永続)
3. user key(64B)を SE 公開鍵でラップ(ECIES: 一時 P-256 → ECDH → HKDF-SHA256 → AES-GCM、暗号は本体の mooncrypt)
4. lock_timeout 失効後の再 unlock: **SE アンラップ → Touch ID → 指紋だけで再解錠**
5. agent/OS 再起動後は必ず master password(両方揮発)

セキュリティ: master password はキャッシュしない / SE 鍵は非永続 / ラップ済み鍵はメモリのみ / 指紋再登録で無効化 / protected_key 変更で失効。

env/file/stdin のパスワード経路は自動化(スクリプト・CI)用のサブ経路として残す。

## 5. macOS で SO_PEERCRED が使えないことへの UX 修正

`agent-ux.md` の「要求元プロセス識別」は Linux 専用機能だったため **macOS では実装不能**。代替(macos に UDS peer credential API なし、lsof 推定は脆弱)を採らず、次のように**スコープと承認で守る**:

- ポリシーのキーを **(鍵 × 操作)** に変更(プロセス条件は削除)
- 承認プロンプトの表示: 「key 'git-sign' to sign」+ 接続順序(要求元表示はなし)
- 監査ログ: peer は `unknown` と記録し、鍵・操作・承認方法・結果を残す
- ソケットは 0600・ユーザー専用ディレクトリに配置(物理的アクセス制限で補完)

## 6. アーキテクチャ(モジュール構成)

```
mbw/
├── moon.mod                   # deps: moonbitlang/core, moonbitstack/mooncrypt, moonbitstack/moonseed
├── AGENTS.md                  # 仕様の正(要求→受け入れ条件→検証コマンド)
├── src/
│   ├── kdf/                   # prelogin→master key / auth hash(Argon2id, PBKDF2)
│   ├── encstring/             # EncString type 0/2(AES-CBC+HMAC)/1,4(RSA-OAEP)/6(鍵ラップ)
│   ├── api/                   # identity token(+TOTP 2FA)/ prelogin / sync / device register
│   ├── vault/                 # vault モデル・鍵階層(user key→item key)・SSH 鍵アイテム
│   ├── agent/                 # ssh-agent プロトコル(list/sign)+ Ed25519/RSA 署名
│   ├── wire/                  # SSH wire コーデック(string/mpint/鍵 blob/署名 blob)
│   ├── uds/                   # C stub + RawFdStream ラップ(POSIX 共通・SO_PEERCRED なし)
│   ├── daemon/                # 常駐ループ・lock_timeout・control socket(unlock/refresh/approve)
│   ├── biometry/              # Touch ID unlock(SE ヘルパー駆動)
│   ├── policy/                # 自動承認ポリシー(鍵×操作)・承認要求キュー
│   ├── audit/                 # append-only 監査ログ
│   └── config/                # JSON 設定・パスワード経路(env/file/stdin/touch-id)
├── cmd/
│   ├── mbw/                   # CLI(unlock/lock/status/list-keys/get/approve/audit/preflight/serve)
│   ├── mbw-agent/             # デーモン本体(--no-daemonize / launchd 用)
│   └── mbw-se-helper/         # Swift SE ヘルパー
├── host/                      # verify loop スクリプト(トランスクリプト assert)
└── nix → ~/nix-pkgs/mbw/flake.nix  # moonbit-overlay・darwin ビルド・openssl wrap(要検証)
```

常駐は launchd(`launchd.plist` を dotfiles 側で管理 — nix-darwin/home-manager 連携)。

## 7. マイルストーン(再構成: Phase P1=オフライン移植 → Phase P2=e2e)

**原則: 外部サービス・ユーザーアカウントを必要とする検証はすべて Phase P2 に後置きし、
P1 はこの VM だけで実装・検証できる範囲を最大化する。**

### Phase P1 — オフライン移植(e2e 前に全実装。この VM で完結)

| T | 内容 | オラクル/テスト(外部不要) |
|---|---|---|
| P1.1 ✅ | KDF(master/auth/enc/mac) | RFC ベクタ・Python 合成・変換単体(実施済) |
| P1.2 | **EncString 復号・暗号化**(type 0,1,2,4,6)・`iv\|ct\|mac` パース | **openssl CLI の独立フィクスチャ生成器**(`host/gen_encstring_fixture.mbtx`)+ 往復 |
| P1.3 | 鍵階層(protectedSymmetricKey 復号・org 鍵 RSA-OAEP・item key type 6 ラップ解除) | 自己生成フィクスチャ(暗号側も実装し往復で検証)+ 構造単体 |
| P1.4 | SSH wire エンコーダ(WireBuf・u32/string/mpint/bool)+ 鍵 blob・署名 blob・公開鍵テキスト形式・fingerprint(SHA256:) | 手作りフレーム + **ssh-keygen 生成物との比較(ローカル)** |
| P1.5 | ssh-agent プロトコル(サーバー側: request identities / sign / 応答形式) | コーデック往復 + **ローカル e2e: この VM で agent を立てて `ssh-add -l`・`ssh-keygen -Y sign` + verify(allowed_signers)** |
| P1.6 | UDS サーバ(C stub + raw_fd + accept ループ・フレーミング) | in-VM ソケット通信のトランスクリプト検証 |
| P1.7 | 署名グルー(mooncrypt Ed25519/RSA-SHA2 → SSH 署名 blob) | `ssh-keygen -Y verify` による検証(ローカル) |
| P1.8 | vault JSON モデル・sync 応答パース | 手作り構造 fixture(実録音は P2 で入手) |
| P1.9 | API クライアント(prelogin/token/sync/device/refresh のリクエスト構築・応答パース) | handcrafted fixture によるパース単体(実 TLS 呼び出しは P2) |
| P1.10 | 設定 + CLI スケルトン(全サブコマンド) | --help・設定パース・終了コード |
| P1.11 | デーモン状態機械(locked/unlocked/lock_timeout/grant)+ control socket プロトコル | ローカルソケット + モック時計 |
| P1.12 | ポリシー(鍵×操作)・承認キュー・監査ログ(append-only) | 純ロジック単体 |
| P1.13 | ECIES(Touch ID 暗号コア)+ Swift SE ヘルパー実装 | ECIES 往復(決定的・固定 Source)。Swift はソースのみ(P2 で実機検証) |
| P1.14 | nix パッケージ(Linux)+ flake の darwin 分岐 | Linux ビルド・openssl wrap 検証 |

### Phase P2L — ローカル e2e(Vaultwarden バイナリ使用。実アカウント・ユーザー入力は不要)

**nixpkgs の `vaultwarden`(1.37.5)を 127.0.0.1 + SQLite で起動**し、同じ nixpkgs の
`rbw`(1.15.0)を bit-for-bit オラクルにする。ユーザーの実サーバー・実アカウントは不要。

| T | 内容 | 前提 |
|---|---|---|
| P2L.1 | ローカル Vaultwarden 起動(SIGNUPS_ALLOWED・sqlite・DOMAIN=http://127.0.0.1:PORT)+ テストアカウント登録 | **登録ペイロード(KDF・protected key 暗号化)を mbw 自身の P1 実装で生成** — 暗号経路を登録段階から行使 |
| P2L.2 | prelogin→login(token)→sync の実動作 | ローカルインスタンス |
| P2L.3 | SSH 鍵アイテム作成(POST /api/ciphers) | **Vaultwarden 1.37 は `encryptedFor` 必須(#385)— テスト harness 側で送付(rbw が 422 で躓く箇所を知識として適用)** |
| P2L.4 | **bit-for-bit: mbw の復号 ≡ rbw の復号(同一 local vault の同一アイテム)** | `rbw config set base_url http://127.0.0.1:PORT`(API key はローカルの `/api/accounts/api-key` から取得) |
| P2L.5 | 実データでの agent ローカル e2e | P1.5 の ssh-add / ssh-keygen -Y verify を実 vault 鍵で |

### Phase P2E — 外部 e2e(ユーザー入力が本当に必要な残り)

| T | 内容 | 前提 |
|---|---|---|
| P2E.1 | git 署名 → **GitHub Verified** | GitHub アカウント・signing key 登録 |
| P2E.2 | darwin 全般(nix build・Swift SE ヘルパー・Touch ID・launchd)+ dogfooding | Mac |

> 実運用(ユーザーの本番 Vaultwarden)への接続は設定の base_url 差し替えのみ。
## 8. リスクと対策

| リスク | 対策 |
|---|---|
| UDS 非対応(#652 open) | raw_fd + 40 行 C stub |
| core/async/tls の OpenSSL 前提(darwin) | T13 で検証。必要なら openssl wrap(mcpx パターン) |
| MoonBit 1.0 RC の流動性 | バージョン固定 + AGENTS.md 追従ノート |
| SE/LAContext API 変更 | ヘルパーを独立プロセスにして影響を局所化 |
| 暗号プロトコル層の正確性 | rbw を bit-for-bit オラクル、fixture・quickcheck |
| サーバ側 API 変更 | 読み取り専用で影響面小、transcript テストで即検知 |

## 9. 見積もり

| モジュール | 規模感 |
|---|---|
| kdf + encstring + vault | ~600 行 |
| api(HTTP 層) | ~400 行 |
| agent + wire + uds | ~700 行 |
| daemon + policy + audit + config + CLI | ~800 行 |
| biometry + Swift ヘルパー | ~250 行(+Swift ~100 行) |
| C stub | ~40 行 |
| テスト・verify loop | 実装と同程度 |
| **合計** | **〜2.8k 行 + テスト** |

---

## 次のアクション

1. `AGENTS.md` を書く(3 ドキュメント統合の仕様の正。macOS 専用・Touch ID 主 UX・SO_PEERCRED なしを反映)
2. リポジトリ初期化 — **開発はこの VM で回す想定**(Linux でもビルド・テスト可能)、darwin 依存部は Mac で検証
3. M0 T1(KDF)から開始
4. 並行: Mac 側の nix ビルド基盤確認(darwin ビルド・launchd plist 方式の決定)
