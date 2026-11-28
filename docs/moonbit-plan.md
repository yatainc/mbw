# mbw — MoonBit Bitwarden headless SSH-agent 実装計画(macOS 専用)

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

## 7. マイルストーン(各タスクに受け入れ条件)

### M0: 暗号スパイク(オラクル: rbw + 仕様ベクタ)※この VM で実施可能

| タスク | 受け入れ条件 |
|---|---|
| T1 KDF | RFC 9106 / RFC 8018 ベクタ + vault fixture を rbw と bit-for-bit 一致 |
| T2 EncString | type 0/2 復号・鍵階層展開が fixture で一致 |
| T3 HTTP 層 | 録音 Vaultwarden 応答の transcript assert |

### M1: ログイン〜鍵取得(実 Vaultwarden + rbw)※API 部は VM でも可

| タスク | 受け入れ条件 |
|---|---|
| T4 identity token(API key + TOTP) | 実 Vaultwarden で token 取得 |
| T5 sync + SSH 鍵復号 | `mbw get sshkey <name> --raw` が rbw と一致 |
| T6 クライアントバージョン広告 | Vaultwarden の SSH 鍵 gating を通過 |

### M2: ssh-agent(標準ツールが検証器)※最終検証は Mac

| タスク | 受け入れ条件 |
|---|---|
| T7 UDS + RawFdStream | stub 経由の listen/accept、トランスクリプト byte 比較 |
| T8 エージェントプロトコル | `ssh-add -l`・`ssh-add -T` が通る |
| T9 署名 | `ssh-keygen -Y sign` → **GitHub Verified**、`ssh -T git@github.com` 成功 |
| T10 監査ログ | 全要求を記録(peer: unknown) |

### M3: daemon UX + Touch ID + 導入(Mac)

| タスク | 受け入れ条件 |
|---|---|
| T11 control socket | `unlock`/`refresh`/`lock`/`status` が動作 |
| T12 lock_timeout / ポリシー | ポリシー外は承認要求→`approve <id>` で保留、監査記録 |
| T13 nix darwin ビルド | `~/nix-pkgs/mbw` flake + **TLS(libssl)の darwin 検証** |
| T14 Swift SE ヘルパー | SE 鍵生成・ECDH が実 Mac で動作 |
| T15 ECIES ラップ | wrap/unwrap 往復の決定的単体テスト(VM で実施可) |
| T16 Touch ID 統合 | lock 失効→指紋で再 unlock。agent 再起動後は master password 必須 |
| T17 dogfooding | **Mac の git 署名を mbw に切替え、日常 unlock が指紋で完結、Verified 継続** |

### M4(MVP 後): MCP インターフェース(アクションのみ・value-blind)、`run --item`(プロセス境界注入)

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
