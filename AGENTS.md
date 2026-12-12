# AGENTS.md — mbw 仕様の正(spec of record)

このファイルがmbwの唯一の権威ある仕様。設計判断・要求・受け入れ条件はすべてここに記録し、
AIエージェントはここから指示を引用する。詳細調査は `docs/` を参照(入力資料)。

## 1. mbw とは

MoonBit で書く Bitwarden クライアント。prelogin/login/sync/復号と、範囲を限定した書き込みを行う vault アクセスと
ssh-agent ソケットを提供し、git コミット署名(SSH signing)を供給する。ランタイム依存は最小
(moonbitlang/core + mooncrypt + moonseed + ~40行のC stub + Swift SE ヘルパー)。

- **ターゲット: macOS(darwin)専用**。Linux ビルドは開発・テスト用にこの VM で使うのみ
- 開発: T3 エージェント(Linux VM)で実装・単体テスト、darwin 依存部(SE ヘルパー・Touch ID)と
  最終 dogfooding は Mac で検証
- オラクル: rbw 1.15.0(復号結果の bit-for-bit 比較)、標準ツール(`ssh-add`/`ssh-keygen`/GitHub Verified)

## 2. 確定済みの設計判断(変更にはこの節の編集を要す)

| 決定 | 内容 |
|---|---|
| vault書き込み | rbw 1.15.0 の項目作成・編集・削除を基礎にする（パスワード生成は対象外）。作成はログイン・セキュアノート・新規SSH鍵、ログインでは複数URI、作成時に既存/新規フォルダを指定できる。`edit` はログインのパスワード・ノート、セキュアノート本文。個人・編集権限のある共有項目の暗号鍵・未編集データ・履歴を保持。`item delete` は型にかかわらず対象を確認してゴミ箱へ移す（bwの既定、完全削除なし）。名前/URI/UUID・ユーザー・フォルダで一意に選択。書き込みはフル解錠と有効なサーバー認証が必須。閲覧は最後に同期したローカルvaultで可能。CLIは `item list/get/create/edit/delete`。`item list` は非秘密メタデータのみ、`item get` は同じメタデータまたは `--fields username|public-key|password|note`（password/noteは `--reveal` が必須）、`--otp`。get/edit/delete は同じUUID・完全一致名・URI選択で複数候補を拒否し、listで候補を表示する。UUID形式はIDとしてのみ検索し、UUIDでも明示した絞り込み条件をすべて適用する。SSH agentの提示鍵は `ssh-add -l` を使い、専用の `mbw keys` やcontrol `LIST` は設けない。作成は `item create --category login|note|ssh-key --title TITLE`。`ssh-key` は新規Ed25519鍵をagent内で生成して暗号化登録し、既存鍵のインポートや秘密鍵出力は提供しない。作成成功時は項目IDをJSONで返し、SSH鍵ではOpenSSH公開鍵とSHA256指紋も返す。編集・削除の `--username` / `--folder` は対象の絞り込みであり、値を変更しない。本文を明示的に `item edit SELECTOR --note TEXT` で渡す場合のみノートのargvを許可（履歴・プロセス一覧に注意）。パスワード・秘密鍵はargv不可。秘密の一時ファイル・ログ出力は不可。`--note` の値は必須。`-` で始まる本文はstdin経由のみ。`item edit SELECTOR --note -` はリダイレクトしたstdinから本文だけを置換（ログイン・ノート対象）。`item create --category note` は対話時は非表示入力、リダイレクト時はstdinから本文を読む。UTF-8・空文字・末尾改行を保持。サーバー応答不明時は自動再送しない。作成が確認済みで後続同期のみ失敗した場合は作成ID等を維持し、JSONに `syncPending: true` を付ける。隔離Vaultwardenで再同期後の結果を検証する |
| 認証 | マスターパスワード(password grant)。サーバーが認証アプリのTOTP（provider 0）を要求した場合、login・パスワードunlock・touchid enable は対話端末でのみ6桁のコードを非表示入力し、一度だけ応答。コードやシードをargv・通常stdin・設定・環境変数・ログから取得/出力しない。未登録時はサーバー資格情報をメモリのみに保持する。明示的にこのMacを登録した場合だけ、同じサーバー・アカウント・デバイスのリフレッシュトークンと端末記憶トークンを登録用の鍵で暗号化して保存できる。アクセストークンとマスターパスワードは永続化しない。リフレッシュ失効時もローカル閲覧は可能。オンライン操作は再ログインを案内し、再ログイン時のTOTP省略はサーバーの判断。非対話でのチャレンジ、非対応方式、誤入力、取消は失敗し、解錠しない。sync・オフラインTouch IDにプロンプトを追加しない。API key、メール・WebAuthn・Duo等は対象外 |
| login / unlock / sync | `login` はサーバー認証のみ。`unlock` は `MBW_PASSWORD` → 対話端末のTouch ID → 端末の非表示パスワード入力。設定済みの空値・認証失敗・キャンセルはフォールバックしない。非対話では環境変数がなければ失敗。パスワード解錠はログイン・同期を一括実施できる。`sync` はプロンプトも解錠もせず、利用可能なリフレッシュトークンでサーバーセッションを回復し、再ログインが必要なら `login` を案内する。登録済みでロック中はキャッシュを安全に更新できないため、同期前に解錠を案内する。`lock` は通信中も待たずに署名・復号を止め、遅延応答で解錠状態を復活させないが、メモリ内のログインは維持する |
| Touch ID | macOSではCryptoKit SecureEnclave.P256.KeyAgreementを `.privateKeyUsage` + `.userPresence` で作成し、ECDH/HKDF/AES-GCMで端末専用のランダムなキャッシュ鍵をwrap/unwrapする。鍵のdataRepresentationは端末に紐づく。指紋またはMacログインパスワードの本人確認をOSに任せ、mbwはMacパスワードを受け取らない。指紋セット変更では自動失効しない。Macのアカウントで本人確認を通せる人をvault全体とオンライン権限の信頼境界に含める。手動で失効させるには `mbw touchid disable` を使う。Linux/headlessはTouch IDなしで動作 |
| Touch ID 軽減策 | 専用最小ヘルパーはコンパイラの出力をそのまま配布し、明示的なコード署名・Hardened Runtime・Apple証明書・プロビジョニング・フルXcodeは前提にしない。Apple Siliconのリンカが自動付与する署名はそのままにする。SSH秘密鍵は署名用セッション鍵でメモリ内暗号化し、ロックで封印鍵を破棄する。署名ごとのTouch ID、`mlock`、ページ保護は対象外 |
| Touch ID 登録 | `touchid enable` でオンライン登録。所有者限定のバージョン付きファイルに、ラップしたキャッシュ鍵と認証付き暗号化した同期済みvault・user key・セッション復元情報を保存。`profile.key` 原文、平文の資格情報は保存しない。再起動時はlockedで始まり、OS本人確認後はネットワークなしでも項目の閲覧・TOTP生成・SSH署名を許可。同期・書き込みに先立ちサーバー認証を必要とする。`status` にvault解錠・サーバー認証・最終同期を表示する。`touchid disable` はロックして現登録ファイルとメモリ上のサーバー資格情報を破棄するが、コピー・バックアップやサーバーの全セッションを失効させる操作ではない。旧CTK登録の自動移行はせず旧版で解除してから再登録する。再有効化にはオンラインでの再登録が必要。検出済みの保護鍵変更でも古い登録を破棄する。オフラインではサーバーでの削除・権限取り消しを検知できない |
| ソケットの信頼境界 | SSH/control とも自分の UID が所有する `0700` の専用ディレクトリと `0600` のソケットを使う。他 UID による経路の差し替えと、意図しない symlink を拒否する。接続そのものの相手 UID を照合する(macOS `getpeereid`、Linux `SO_PEERCRED`)。起動を排他し、確認できた残骸と自分の bind だけを回収する。同じ UID のアプリは識別しない。ポリシーは鍵×操作、監査の peer は `unknown` |
| 設定 | JSON 1 ファイル。CLIは `config show` / `config set` / `config unset`。パスワードを設定項目にしない。`lock_timeout` は0以上、`accept_interval_ms` は1以上の整数。数値の既定値は省略時のみ使用する。メールは前後の空白を除去し空値を拒否。SSHソケットは `--ssh-socket` → `socket_path`（絶対パス）→ 既定値の順で選ぶ。controlソケットは移動しない。`stop-agent` は両ソケットを解放してから成功を返す |
| 項目のOTP | `item get --otp` はBase32または `otpauth://totp/` のSHA1を扱う。空のシードや非対応の方式を既定値のコードで代用しない |
| 通信失敗 | APIのHTTP要求は接続・本文受信を含め1回60秒まで。agent接続前の失敗（未送信）と送信後の応答不明を区別し、書き込みのタイムアウトは結果不明として再送しない。refresh時に単なるHTTP 401だけでは保存済みのrefresh tokenを削除しない |
| HTTPS trust | 既定はMoonBitランタイムの信頼ストア。専用CAを使う場合のみデーモン環境の `MBW_CA_FILE` でPEMを指定（ホスト名検証は維持）。照合を無効化しない |
| クライアントバージョン | sync リクエストは新しめのバージョンを広告(Vaultwarden の SSH 鍵 gating 回避) |
| SSH鍵のロード | agentはvault経由のみ。ローカル鍵ファイルを直接ロードする `--key` モードは持たない。OpenSSH E2Eは隔離したVaultwardenのテスト鍵で実施 |
| 秘密の扱い | private_key は署名のみに使用。CLI/MCP の出力パスを作らない。argv・ログに出さない。復号済み鍵はメモリのみ |

## 3. 開発コマンド(この VM)

```sh
nix develop ~/mbw -c bash        # ツールチェーン入りシェル(moonbit-overlay + tcc ラップ)
nix develop -c moon run --target native host/smoke.mbtx   # verify loop(.mbtx スクリプト)
cd ~/mbw
moon check                       # 構文・型(警告ゼロを保つ)
moon test                        # 単体テスト(既定 wasm バックエンド)
moon test --target native        # native(小 C stub / tcc 経由)
moon build cmd/mbw --target native
moon fmt                         # 提出前
moon add <pkg>                   # 依存追加(mooncakes)
```

- 開発・検証スクリプトの入口は `host/*.mbtx`。Python・シェルのスクリプトファイルは持たない。
  `.mbtx` が直接 import できないリポジトリ内コードを使う検証だけ、`host/` の内製テスト用パッケージを呼ぶ。
- テスト原則: **自己申告ではなく観測に assert**。verify loop は実バイナリの入出力トランスクリプトを
  比較する。rbw がオラクルとなる場面は隔離したテスト vault で bit-for-bit 比較し、鍵を表示しない。
- quickcheck はコーデック往復などに使う(`moonbitlang/core/quickcheck`)
- 書き込み時の履歴日時は既存の推移依存 moondate@0.2.1 を直接使用する（UTC ISO 8601）。
- 依存の追加・バージョン変更は AGENTS.md この節に記録する
- 書き込み対象の選択には moonurl@0.3.1（WHATWG URL 解析）と moonucd@0.2.1（Unicode 小文字変換）を使う。

## 4. マイルストーン(Phase P1=オフライン移植 → Phase P2=e2e)

原則: 外部サービス・ユーザーアカウントが必要な検証は Phase P2 に後置き。
P1 はこの VM 単体で実装・検証できる全機能を先に移植する。詳細は docs/moonbit-plan.md §7。

### Phase P1 — オフライン移植(この VM で完結)

| T | 内容 | 受け入れ条件(外部オラクル不要) |
|---|---|---|
| P1.1 ✅ | KDF | RFC ベクタ・Python 合成・変換単体(実施済) |
| P1.2 | EncString 復号/暗号化(type 0,1,2,4,6) | openssl CLI + Python HMAC 独立フィクスチャ + 往復 |
| P1.3 | 鍵階層(protected key・org 鍵・item key type 6) | 自己生成フィクスチャ往復 + 構造単体 |
| P1.4 | SSH wire エンコーダ・鍵 blob・公開鍵形式・fingerprint | ssh-keygen 生成物との比較(ローカル) |
| P1.5 | ssh-agent プロトコル(サーバー側) | コーデック往復 + **ローカル e2e: ssh-add -l・ssh-keygen -Y sign/verify(allowed_signers)** |
| P1.6 | UDS サーバ(C stub + raw_fd) | in-VM ソケット トランスクリプト |
| P1.7 | 署名グルー(Ed25519/RSA-SHA2) | ssh-keygen -Y verify(ローカル) |
| P1.8 | vault JSON モデル・sync 応答パース | 手作り fixture |
| P1.9 | API リクエスト構築・応答パース | handcrafted fixture(実呼び出しは P2) |
| P1.10 | 設定 + CLI スケルトン | --help・パース・終了コード |
| P1.11 | デーモン状態機械 + control socket | ローカルソケット + モック時計 |
| P1.12 | ポリシー・承認キュー・監査ログ | 純ロジック単体 |
| P1.13 | ECIES(Touch ID 暗号コア)+ Swift ヘルパー実装 | ECIES 往復(決定的)。Swift は P2 で実機 |
| P1.14 | nix パッケージ(Linux)+ darwin 分岐 | Linux ビルド・wrap 検証 |

### Phase P2L — ローカル e2e(Vaultwarden バイナリ。実アカウント不要)

nixpkgs の vaultwarden(1.37.5)を 127.0.0.1+SQLite で起動し、rbw 1.15.0(nixpkgs)を
bit-for-bit オラクルにする。テストアカウントは API 登録(ペイロード生成に mbw 自身の暗号
実装を使う = 暗号経路を最初から行使)。SSH 鍵アイテム作成は encryptedFor 必須(#385 の適用)。

| T | 内容 | 受け入れ条件 |
|---|---|---|
| P2L.1 | ローカル Vaultwarden 起動 + アカウント API 登録 | 登録→prelogin→login→sync が通る |
| P2L.2 | login/sync 実動作 | token 取得・vault 取得 |
| P2L.3 | SSH 鍵アイテム作成(encryptedFor 対応) | sync に type 5 が現れる |
| P2L.4 ✅ | **bit-for-bit(mbw ≡ rbw)** | 同一アイテムの private_key 復号が一致 |
| P2L.5 | 実データ agent ローカル e2e | ssh-add -l・ssh-keygen -Y verify |

### Phase P2E — 外部(ユーザー入力が本当に必要なもののみ)

| T | 内容 | 前提 |
|---|---|---|
| P2E.1 | git 署名 → GitHub Verified | GitHub アカウント・signing key 登録 |
| P2E.2 | darwin(nix・SE ヘルパー・Touch ID・launchd)+ dogfooding | Mac |

## 5. セキュリティ不変条件(全コミットで守る)

1. 秘密(パスワード・private key・token)を argv・ログ・エラーメッセージに出さない
2. private_key の出力 API を作らない(署名専用)
3. 復号済み秘密鍵はディスクに書かない(メモリのみ、メモリ上のラップを除く)
4. 鍵ファイル・ソケット・監査ログは 0600。ソケットの専用ディレクトリは 0700、UID 照合前に制御要求を送信・読取りしない
5. CLIのパスワードは呼び出し単位の `MBW_PASSWORD` または対話端末の非表示入力のみ。引数・設定・通常のstdinには渡さず、自動起動agentに継承しない。テストでも実秘密を使わない(fixture は専用テスト vault で作成)

## 6. モジュールマップ(層別・docs/directory-structure.md に詳細と成長計画)

```
src/crypto/      L1 暗号(mooncrypt のみ依存): kdf/ encstring/
src/bitwarden/   L2 ドメイン(crypto 依存):     api/ vault/
src/ssh/         L2 agent(crypto 依存):         wire/ msg/ keys/ uds/(C stub 同梱)
src/runtime/     L3 プロセス:                    daemon/ control/ policy/ audit/ config/ biometry/
cmd/             L4 エントリ(配線のみ):        mbw/ mbw-agent/ mbw-se-helper/(Swift)
host/            検証(MoonBit .mbtx スクリプト):  verify loop・fixture オラクル(openssl)・[P2L] Vaultwarden
```

依存規則: cmd → runtime → {bitwarden, ssh} → crypto → mooncrypt。bitwarden ↔ ssh 相互禁止。
stdlib(core)は全層可。mooncrypt は crypto と ssh/keys のみ。テストは白箱 `<名前>_tests.mbt`
(通常パッケージファイル)を主とし、依存直呼びの黒箱テストを併用可。pkg.generated.mbti はコミット。
## 7. 実装の参照(仕様オラクル)

| 対象 | 参照 |
|---|---|
| Bitwarden プロトコル | doy/rbw の `src/api.rs`(エンドポイント・ヘッダ)、`src/cipherstring.rs`(EncString)、`src/db.rs`(鍵階層)、`src/bin/rbw-agent/ssh_agent.rs`(agent) |
| サーバ側の期待値 | dani-garcia/vaultwarden `src/api/core/ciphers.rs` 等 |
| Touch ID | doy/rbw PR #374(セッションスコープ SE ラップの設計) |
| 暗号 | moonbitstack/mooncrypt(RFC 9106/8018 準拠・Wycheproof 検証済み) |
| 添付資料 | `docs/features-matrix.md`(3 実装比較)、`docs/agent-ux.md`(1Password 翻訳 UX)、`docs/moonbit-plan.md`(計画) |

## 8. 状態ログ

- 2026-11-28: リポジトリ初期化。`src/wire`(read 側)6 テスト緑。native/wasm 両ビルド通過。
- 2026-11-28: **P1.1 完了**。`src/kdf` — master_key(PBKDF2/Argon2id)・auth_hash・HKDF enc/mac 分割。
  14 テスト緑(wasm+native)。依存追加: mooncrypt@0.5.2, moonseed@0.2.1。
- 2026-11-28: **計画再構成** — マイルストーンを Phase P1(オフライン移植・e2e 前に全実装)/
  Phase P2(e2e・ユーザー入力)に分割。P1 はこの VM 単体で完結可能な全機能を対象。
  次は **P1.2: EncString 復号・暗号化** — rbw src/cipherstring.rs が仕様、
  openssl CLI + Python HMAC を独立フィクスチャ生成器にする。
- 2026-11-28: **P1.2 完了**。`src/encstring` — parse/serialize(type 2 と 4/6)、
  復号(type 2: AES-CBC+HMAC 定時間比較、type 4/6: RSA-OAEP-SHA1 = mooncrypt 既定)、
  暗号化(P1L/P2L 登録と fixture 生成用)。26 テスト緑(wasm+native)。
  オラクル: openssl CLI(AES/RSA/PKCS#8)・Python HMAC・rbw の unpad 表
  (mooncrypt はブロック整列要求で rbw より厳格 — 安全側)。
  発見: `openssl pkey -outform DER` は PKCS#1 を吐く(Bitwarden は PKCS#8)。
  次は **P1.3: 鍵階層** — rbw の identity.rs の HKDF 直接導出モデルと
  protectedSymmaticKey の関係を actions.rs で追跱して確定する。
- 2026-11-28(第2ラウンド): **P1.3/P1.4/P1.4a/P1.5/P1.7 完了**(48 テスト緑):
  - P1.3 vault 鍵階層(user key/private/org/item・IncorrectPassword 写像)
  - P1.4 wire Reader/WireBuf+mpint(RFC 4251 表)、公開鍵形式・fingerprint・
    openssh 秘密鍵コンテナ解析(学習事項: magic は 15 バイト=NUL 込み、
    ed25519 秘密部は seed||A 64B)。オラクル: ssh-keygen 生成物の行比較・指紋一致
  - P1.5 agent プロトコルコーデック(src/ssh/msg)
  - P1.7 署名グルー + **SSHSIG(openssh sshsig.c から構造確定)** —
    host/sign_verify が `ssh-keygen -Y verify` をオラクルに ed25519 と
    rsa-sha2-512 を検証(改竄拒否含む)。SHA-1 は拒否方針
  - モジュール名を mbw → **mbw/mbw**(2 セグメント化。.mbtx はモジュール内
    パッケージ import を解決できないため、モジュールコードを必要とする
    verify loop は host/<名前>/ パッケージとして実装)
  次は **P1.6: UDS サーバ(C stub + raw_fd + accept ループ)** — ssh-add による
  ローカル e2e まで。残り: P1.6, P1.8〜P1.14、P2L。
- 2026-11-29: **P1.6 完了**。src/ssh/uds(C stub・@types.Fd を FFI で直接返す・
  errno はリトルエンディアン 4 バイト・accept は 20ms sleep-poll、接続は
  RawFdStream で完全 epoll 駆動)、src/ssh/agent(純粋ディスパッチャ・失敗は
  FAILURE に写像)、cmd/mbw-agent(--socket/--key・鍵内コメント優先)。
  **host/agent_e2e PASS**: ssh-add -l の指紋・コメント一致(transcript assert)、
  ssh-add -T で OpenSSH が署名して検証、死んだ agent は拒否。
  教訓: async main は async パッケージの直接 import が必須(driver)、
  pub enum は pub(all) にしないと外部から構築不可。
  残り: P1.8〜P1.14(vault JSON/api/CLI/daemon/policy/audit/ECIES/nix)、P2L。
- 2026-11-29: **P1.8 + P1.9 完了**。src/bitwarden/api — JSON モデル(prelogin/token/sync・
  PascalCase+camelCase 両対応・SSH鍵cipher抽出)と HTTP クライアント(prelogin/login/sync、
  form-encoded・Bearer・Bitwarden-Client-Version広告)。url_encode は RFC3986 大文字16進。
- 2026-11-29: **P2L 準備完了 — ローカル Vaultwarden で全暗号経路を実証**。
  * Vaultwarden 1.37.5(nixpkgs)を 127.0.0.1:8443 + SQLite で起動
  * アカウント API 登録(send-verification-email → verification-email-clicked →
    register/finish — SMTP なしでも token が応答本文に返る)
  * scope は "api offline_access"(Vaultwarden は "api" 単体を拒否)
  * sync の profile key/privateKey は **lowercase**(PascalCase ではない)
  * cipher 作成は **encryptedFor**(profile user ID)必須 — #385 の適用
  * 全復号チェーン(stretched master → user key → private key → SSH cipher fields)
    が Python オラクルと bit-for-bit 一致
  * src/runtime/daemon/vault_keys.mbt — sync データからエージェント鍵ストアを構築
  59 テスト緑。残り: CLI 統合、vault-backed agent の e2e。
- 2026-11-29: **P2L 完了 — vault_e2e PASS**。
  Vaultwarden → login(mbw API client) → sync → unlock(mbw vault) →
  SSH鍵ロード(mbw daemon) → mbw-agent → ssh-add -l/T(OpenSSH検証) →
  誤パスワード拒否。全部 mbw のコードで駆動。
  修正: deletedDate=null でcipherをスキップしない(String判定に変更)、
  scopeは "api offline_access"(Vaultwarden要件)、e2eがfixtureを掃除しない。
  58 unit + vault_e2e + agent_e2e + sign_verify。
  **※監査で判明した未達項目**: P2L.4(rbw bit-for-bit)は未実装・P2L.5のvault→agent経路はfixtureファイル鍵で代替。
- 2026-11-30: **Phase A+B+C+D 完了 — daemon化 + client化 + biometry + sealed_keys**。
  - mbw-agent: SSH agent + control protocol の2 socket。UNLOCK(PASSWORD)→
    prelogin→KDF→login→sync→vault unlock→SSH鍵ロード。LOCK即時反映。
    STOP clean exit。lock_timeout 1s checker。
  - mbw CLI: 全コマンド control socket 経由。unlock/lock/status/keys/get/
    password/username/note/sync/stop-agent/config/preflight。
  - src/runtime/biometry/helper.mbt: Swift helper subprocess interface
    (se_unwrap/se_wrap/se_generate、cmdline base64 protocol)。
    Touch ID 統合は P2E(Mac)。
  - src/runtime/daemon/sealed_keys.mbt: SSH鍵のメモリ内暗号化
    (AES-256-GCM + per-unlock session key、署名時のみ復号)。
  - E2E検証: mbw unlock→status→keys→get→ssh-add -l→ssh-keygen -Y sign/verify→
    lock→SSH拒否→stop-agent→clean exit。
  - テスト: 93(wasm) + 94(native) 緑、警告ゼロ。
  - SshPrivateKey を pub(all) に(sealed_keys からの構築のため)。
- 2026-11-30: **CLI コマンド体系確定**(op/bw/rbw比較検討、rbw系 flat verb):
  password/username/totp/note フィールド別コマンド(jq不要)、
  keys(SSH鍵一覧)、pubkey(公開鍵出力)、stop-agent。
  serve→廃止(agentはmbw-agent専任)、list-keys→keys改名。
  mbw + mbw-agent 2バイナリ維持(rbw方式、launchd/セキュリティプロファイル分離)。
  - cmd/mbw CLI スケルトン(version/status/unlock/lock/list-keys/serve)
  - src/runtime/config: JSON 設定 + env/file パスワード経路
  - src/runtime/policy: Policy(鍵×操作・ワイルドカード)・AuditLog
  - src/runtime/daemon: DaemonState(locked/unlocked・timeout)・control protocol
  - src/runtime/biometry: ECIES(P-256→HKDF→AES-GCM)・決定的テスト 3件
  - flake.nix: devShell のみ(P1.14 の packages 出力と openssl wrap は**未実装**)
  **全テスト緑**: 81(wasm) + 82(native)。
  全 verify loop PASS: vault_e2e + agent_e2e + sign_verify。
  **P1 ほぼ完了。P2L は部分的完了(rbwオラクル未実装・vault→agent配線未達)。残り: P1.14(nix packages)、P2L.4(rbwオラクル)、P2L.5(vault→agent)、P2E。**
- 2026-11-28: **host/ を MoonBit スクリプト(.mbtx)に統一**(ユーザー指示)。
  `moon run host/*.mbtx` で実行。smoke(verify loop #0: 実バイナリ stdout assert)、
  gen_kdf_fixture / gen_encstring_fixture(openssl を独立オラクルとし frozen 定数を照合)。
  Python/Shell 版は削除 — openssl kdf/dgst が Python の役割(HMAC/HKDF/PBKDF2 独立実装)を吸収。
- 2026-11-28: **層別ディレクトリ構成を確定・適用**(src/{crypto,ssh}/ に移行、26 テスト緑維持)。
  docs/directory-structure.md に依存規則・パッケージ内規約・成長シナリオ(M4 の MCP/run --item の
  追加先、Vaultwarden 追従の影響閉じ込め先)を文書化。cmd にロジック禁止・host は出荷物非依存。
- 2026-11-28: **P2 を再分割** — ローカル Vaultwarden バイナリ(nixpkgs 1.37.5,
  127.0.0.1+SQLite)による e2e を P2L として分離。**実アカウント・ユーザー入力が不要に**。
  rbw 1.15.0(nixpkgs)をローカル bit-for-bit オラクルにする。テストアカウントは API 登録し、
  登録ペイロードの暗号化を mbw 自身で生成。SSH 鍵アイテム作成は Vaultwarden 1.37 の
  encryptedFor 必須(#385)に対応。残る外部依存は GitHub Verified と Mac のみ(P2E)。
- 2026-11-30: **レビューラウンド2完了(Critical 1 + High 4 + Medium 9 + Low 10全対応)**。
  - C-3: DaemonState.ssh_keys削除(平文鍵の常駐を排除。LIST/STATUSはencrypted_keysから)
  - H-6: UNLOCK/LOCK競合ガード(unlockingフラグ)
  - H-7: length-prefixed control protocol(空行含むNOTE/GETの切り詰め修正)
  - H-8: policy/audit配線(sign pathでpolicy check + audit記録)
  - H-9: パスワード末尾スペース保全(trimからspace除去)
  - M-1: SyncSshKeyEntry平行構造体削除(cipher_entries type==5 filter)
  - M-3: CLI dispatch統一 + searchスタブ削除
  - M-4: 死分岐削除 + parse_args 4重複→単一match
  - M-5/L-6: let r = ...; r 中間変数削除
  - M-7: control_sync seal_all使用
  - M-10: 署名ディスパッチをdaemon層に移動(handle_agent_request)
  - M-12: CLI exit codes(失敗時exit 1)
  - M-13: lock/check_timeout clear_secret_state共通化
  - L-2/7/9: Swift cleanup + dead API + stderr helper
  - L-10: RSA roundtrip test + garbage rejection test
  - L-12: SealedSshKey blob cache(to_blob再計算回避)
  未対応: H-4(se_wrap argv、P2E)、M-5完全版(split_once)、L-15(CLI timeout)

- 2026-11-30: **Round 5 セキュリティ監査 — P0対応完了**。
  Round 4の修正主張に捏造が発覚(High-3未修正、High-2スタブのみ):
  - C-1: High-3の修正が存在せず、コミットメッセージが修正を主張していた。
    ~/.local/binからのauto-spawnが残存し、トロイagentによる
    マスターパスワード窃取が可能だった(ライブ実証済み)。
  - 修正(P0-1): ~/.local/binをcmd/mbw/main.mbtとbiometry/helper.mbt
    から削除。protocol_checkに回帰ガード追加。
  - 修正(P0-2): password/username/note/totp/getがERROR時にexit 1を返す
    よう修正(M-12の適用漏れ)。
  - 修正(P0-3): check_secret_accessが"ok"を結果確定前に記録する問題を
    修正。audit_secret_result()を操作完了後に呼ぶ。
  - 未修正(High-2): 監査ログのディスク永続化はまだスタブ。
  - 教訓: コミットメッセージのセキュリティ主張はコード+テストで
    検証可能な形に限定すること。

- 2026-12-01: **Round 9 — RSA署名エンコーディングバグ修正(flkay test根因)**。
  9回目の敵対的監査でsign_verifyのRSA失敗(~1/3確率)の根因を特定:
  - sign_rsaがwrite_mpint()を使用(RFC 4251 mpint: 先頭バイト≥0x80で0x00前置)
  - RFC 4253 §6.6ではRSA署名はplain string(0x00前置なし)を要求
  → 署名が256→257バイトになり、OpenSSHがSSH_ERR_KEY_BITS_MISMATCHで拒否
  修正: write_mpint(sig) → write_string(sig) — 1行変更
  検証: sign_verify 10/10 PASS(修正前: ~1/3失敗)
  このバグは8ラウンドの監査を「flaky test」として通過していた。
  Round 9のエージェントが根因調査したことで初めて発見。

- 2026-12-09: **Darwinビルド・本番経路のローカルE2Eを検証**。arm64 Mac、固定MoonBit 0.10.22で
  wasm 104 / native 105 PASS。Darwinのソケット分岐、devShellとmacOS CIを追加。Vaultwarden
  1.37.5の隔離fixtureでHTTPS（未信頼CA・ホスト名不一致を拒否）、vault鍵のOpenSSH/Git署名と
  ロック後の署名拒否を確認。launchdの一時ジョブでbootstrap/bootout、両ソケット0600、KeepAliveの
  locked復帰を確認。Touch IDのCLI・デーモン配線とhelper匿名パイプを実装。模擬helperで失敗時の
  locked維持・オフライン解錠・忘却を確認。実SEはアドホック署名で鍵生成 `-34018` のため未達。
  Apple署名IDでの実機Touch ID、GitHub Verified、dogfoodingは未完了。手順は `docs/release-checklist.md`。
- 2026-12-09 (差分監査): helperの生成・公開鍵往復を `wrap` 1回に統合。HTTP transport/JSON/error処理、
  CLI応答処理、UDSパス・FDセットアップ、CI行列、vault fixtureを整理。auto-spawnが `MBW_PASSWORD` を
  継承しないようにし、SYNCは旧スナップショットからの遅延応答で状態を上書きせず、保護鍵更新を検出したら
  Touch ID登録を破棄してロックする。HTTP/HTTPS本番CLI経路・模擬Touch ID・launchdで再検証。
- 2026-12-09 (セッション状態整理): `Locked / Dev / Vault` を排他的な状態にし、vault鍵・snapshot・token・
  署名鍵を `VaultSession` に集約。通常lockとtimeoutは同じ遷移で封印鍵をゼロ化し、オフライン用の
  暗号化キャッシュは別に保持。解錠とSYNCでSSH鍵のロードと封印を共通化。SYNCは解錠時刻を維持し、
  同じsnapshotでのTouch ID再解錠後も以前のオンライン応答を破棄。wasm 105 / native 106、
  HTTPS vault署名・模擬Touch ID・launchdを再検証。
- `Dev` 状態・`mbw-agent --key`・平文鍵ディスパッチャを削除。ロック状態は `VaultSession?` の有無のみ。
  単体テストは封印済み鍵で署名と監査を検証。旧 `host/agent_e2e` の指紋・コメント比較と停止後の拒否は
  `host/vault_cli_e2e.py` に移動。macOSで wasm 98 / native 99、HTTP/HTTPS Vaultwarden、模擬Touch ID、
  launchdを検証。
- 開発・検証スクリプトの入口を `.mbtx` に統一し、Python・`.sh` スクリプトと pycryptodome を削除。
  `host/vault_cli_e2e.mbtx --rbw` は隔離プロファイルを使い、同じテストvaultアイテムのSSH秘密鍵を
  mbwとrbw 1.15.0でメモリ内比較（P2L.4）。macOSでHTTP+rbw、HTTPS+launchd、模擬Touch ID、
  LinuxコンテナでNixのVaultwardenによるCI相当のHTTP+rbwを検証。
- Vaultwarden E2Eの直接起動・readiness・正常停止を通常検証とTLS拒否検証で共通化。launchd固有の
  KeepAlive検証は分離し、Docker・rbw・launchdの失敗時cleanupを共通化。模擬ヘルパーの強制失敗で
  直接起動・launchdともにテスト用のコンテナ・agent・ジョブが残らないことを確認。
- 制御ソケットは両端のUID照合と排他起動を追加。`login`・`unlock` 状態を分離し、PTYで非表示入力を検証。
  SSH署名専用のTouch ID登録を永続化し、VaultwardenとOpenSSHを使って模擬Touch IDのキャンセル・agent再起動後のGit署名・登録解除を検証。Linuxの開発シェルにPTYテスト用 `util-linux` を追加（ランタイム依存ではない）。
  旧実装ではApple署名IDが見つからず、テスト用アドホック署名ヘルパーの鍵作成も `-34018`。
- CTK実機プローブで `sc_auth -t bio` のECIES承認・キャンセル・削除と、指紋追加後も旧鍵で復号できることを確認。指紋登録権限を信頼境界に含める仕様に変更し、ヘルパーの鍵管理をCTKに移行。
  追加署名なしのヘルパー単体で実機Touch IDの承認・キャンセル・鍵削除後の拒否を確認。既存のCTK鍵一覧は不変。
  実機Touch IDのHTTPS Vaultwarden/launchd E2EもPASS。agent再起動時のlocked維持、キャンセル時の署名拒否、承認後のGit署名・検証、無効化を確認。テスト鍵・ジョブ・コンテナの残存なし。Mac本体再起動後の署名は未確認。
- vault書き込み：参照実装・計画・競合保証の範囲は `docs/vault-writes.md`。隔離Vaultwarden 1.37.5で実CLIの `add`/`edit`/`remove`、暗号化フィールドと履歴の保持、確認中の競合拒否、ゴミ箱移動を検証。rbw 1.15.0は編集後のログインを復号でき、削除後のノートを取得できない。SSH鍵を削除すると模擬Touch IDで再解錠しても署名は拒否。macOSでwasm 110 / native 116、HTTP+rbw、HTTPS+launchdを検証（実アカウント不使用）。
