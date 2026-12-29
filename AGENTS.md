# AGENTS.md — mbw 仕様の正(spec of record)

このファイルがmbwの唯一の権威ある仕様。設計判断・要求・受け入れ条件はすべてここに記録し、
AIエージェントはここから指示を引用する。詳細調査は `docs/` を参照(入力資料)。

## 1. mbw とは

MoonBit で書く Bitwarden CLI と SSH agent。vault の閲覧・限定的な更新・TOTP 生成・Git の SSH 署名を提供する。

- **製品ターゲット: Apple Silicon macOS**。Linux は開発・CI 用。Secure Enclave と launchd は Mac で検証する。
- 利用手順は [README](README.md)、信頼境界は [SECURITY.md](SECURITY.md)、現行構成は [architecture](docs/architecture.md)。
- [設計検討・作業履歴](docs/archive/) は当時の記録。旧コマンド・実装案・進捗を現行要件として扱わない。
- オラクル: rbw 1.15.0(復号結果の bit-for-bit 比較)、標準ツール(`ssh-add`/`ssh-keygen`/GitHub Verified)

## 2. 確定済みの設計判断(変更にはこの節の編集を要す)

| 決定 | 内容 |
|---|---|
| vault書き込み | rbw 1.15.0 の項目作成・編集・削除を基礎にする（パスワード生成は対象外）。作成はログイン・セキュアノート・新規SSH鍵、ログインでは複数URI、作成時に既存/新規フォルダを指定できる。`edit` はログインのパスワード・ノート、セキュアノート本文。個人・編集権限のある共有項目の暗号鍵・未編集データ・履歴を保持。`item delete` は型にかかわらず対象を確認してゴミ箱へ移す（bwの既定、完全削除なし）。名前/URI/UUID・ユーザー・フォルダで一意に選択。書き込みはフル解錠と有効なサーバー認証が必須。閲覧は最後に同期したローカルvaultで可能。CLIは `item list/get/create/edit/delete`。`item list` は非秘密メタデータのみ、`item get` は同じメタデータまたは `--fields username\|public-key\|password\|note`（password/noteは `--reveal` が必須）、`--otp`。get/edit/delete は同じUUID・完全一致名・URI選択で複数候補を拒否し、listで候補を表示する。UUID形式はIDとしてのみ検索し、UUIDでも明示した絞り込み条件をすべて適用する。SSH agentの提示鍵は `ssh-add -l` を使い、専用の `mbw keys` やcontrol `LIST` は設けない。作成は `item create --category login\|note\|ssh-key --title TITLE`。`ssh-key` は新規Ed25519鍵をagent内で生成して暗号化登録し、既存鍵のインポートや秘密鍵出力は提供しない。作成成功時は項目IDをJSONで返し、SSH鍵ではOpenSSH公開鍵とSHA256指紋も返す。編集・削除の `--username` / `--folder` は対象の絞り込みであり、値を変更しない。本文を明示的に `item edit SELECTOR --note TEXT` で渡す場合のみノートのargvを許可（履歴・プロセス一覧に注意）。パスワード・秘密鍵はargv不可。秘密の一時ファイル・ログ出力は不可。`--note` の値は必須。`-` で始まる本文はstdin経由のみ。`item edit SELECTOR --note -` はリダイレクトしたstdinから本文だけを置換（ログイン・ノート対象）。`item create --category note` は対話時は非表示入力、リダイレクト時はstdinから本文を読む。UTF-8（最大65,536バイト）・空文字・末尾改行を保持。サーバー応答不明時は自動再送しない。作成が確認済みで後続同期のみ失敗した場合は作成ID等を維持し、JSONに `syncPending: true` を付ける。隔離Vaultwardenで再同期後の結果を検証する |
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

## 3. 開発・検証（リポジトリのルートから）

```sh
nix develop -c bash
moon update                      # 初回・依存更新時
moon fmt --check                 # 整形は moon fmt
moon check --target native --no-mbti --deny-warn
moon test --deny-warn
(umask 022; moon test --target native --deny-warn)
(umask 077; moon test --target native --deny-warn)
moon build cmd/mbw cmd/mbw-agent --target native
PATH="$PWD/_build/native/debug/build/cmd/mbw:$PATH" moon cram test -- cmd/mbw/item_cli.t
moon run --target native host/smoke.mbtx
moon run --target native host/protocol_check.mbtx
moon run --target native host/sign_verify.mbtx
moon info --target native         # §6 のライブラリ API を確認
```

- MoonBit は `flake.lock` の固定版を使用。暗号は mooncrypt@0.5.2、乱数は moonseed@0.2.1。

- 開発・検証スクリプトの入口は `host/*.mbtx`。Python・シェルのスクリプトファイルは持たない。
  `.mbtx` が直接 import できないリポジトリ内コードを使う検証だけ、`host/` の内製テスト用パッケージを呼ぶ。
- テスト原則: **自己申告ではなく観測に assert**。verify loop は実バイナリの入出力トランスクリプトを
  比較する。rbw がオラクルとなる場面は隔離したテスト vault で bit-for-bit 比較し、鍵を表示しない。
- quickcheck はコーデック往復などに使う(`moonbitlang/core/quickcheck`)
- 書き込み時の履歴日時は既存の推移依存 moondate@0.2.1 を直接使用する（UTC ISO 8601）。
- 依存の追加・バージョン変更は AGENTS.md この節に記録する。`flake.nix` の Mooncakes アーカイブ（推移依存を含む）のバージョンと SHA-256 も更新し、`nix build` で検証する。
- 書き込み対象の選択には moonurl@0.3.1（WHATWG URL 解析）と moonucd@0.2.1（Unicode 小文字変換）を使う。

## 4. 受け入れ条件と検証状況

ID は初期計画との対応用。検証手順と実施済み・未実施の区別は [リリース前チェックリスト](docs/release-checklist.md) を参照。
実機・外部サービスの合格を模擬ヘルパーやローカルの Git 署名で代用しない。

### Phase P1 — 単体・ローカル検証

| T | 内容 | 受け入れ条件 |
|---|---|---|
| P1.1 | KDF | RFC ベクタ・OpenSSL 独立オラクル・変換単体 |
| P1.2 | EncString 復号/暗号化(type 0,1,2,4,6) | OpenSSL CLI（HMAC 含む）独立フィクスチャ + 往復 |
| P1.3 | 鍵階層(protected key・org 鍵・item key type 6) | 自己生成フィクスチャ往復 + 構造単体 |
| P1.4 | SSH wire エンコーダ・鍵 blob・公開鍵形式・fingerprint | ssh-keygen 生成物との比較(ローカル) |
| P1.5 | ssh-agent プロトコル(サーバー側) | コーデック往復 + **ローカル e2e: ssh-add -l・ssh-keygen -Y sign/verify(allowed_signers)** |
| P1.6 | UDS サーバ(C stub + raw_fd) | in-VM ソケット トランスクリプト |
| P1.7 | 署名グルー(Ed25519/RSA-SHA2) | ssh-keygen -Y verify(ローカル) |
| P1.8 | vault JSON モデル・sync 応答パース | 手作り fixture |
| P1.9 | API リクエスト構築・応答パース | handcrafted fixture(実呼び出しは P2) |
| P1.10 | 設定 + CLI スケルトン | --help・パース・終了コード |
| P1.11 | デーモン状態機械 + control socket | ローカルソケット + モック時計 |
| P1.12 | ポリシー・承認・監査 | 鍵×操作の判定と監査結果をテスト。現在は承認要求を拒否し、監査はメモリ内。承認キューは未実装 |
| P1.13 | Secure Enclave ヘルパーと v2 登録 | 不正入力・スコープ・改変の拒否、永続化失敗、再起動・失効、実機で両認証方式を検証 |
| P1.14 | Nix パッケージと Darwin 分岐 | `nix build`。Darwin は CLI・agent・Swift ヘルパーをストアの絶対パスで関連付け、Linux は CLI・agent と OpenSSL の実行時探索パスを設定。配布版の検証手順はリリース前チェックリストを参照 |

### Phase P2L — ローカル e2e(Vaultwarden バイナリ。実アカウント不要)

nixpkgs の vaultwarden(1.37.5)を 127.0.0.1+SQLite で起動し、rbw 1.15.0(nixpkgs)を
bit-for-bit オラクルにする。テストアカウントは API 登録(ペイロード生成に mbw 自身の暗号
実装を使う = 暗号経路を最初から行使)。SSH 鍵アイテム作成は encryptedFor 必須(#385 の適用)。

| T | 内容 | 受け入れ条件 |
|---|---|---|
| P2L.1 | ローカル Vaultwarden 起動 + アカウント API 登録 | 登録→prelogin→login→sync が通る |
| P2L.2 | login/sync 実動作 | token 取得・vault 取得 |
| P2L.3 | SSH 鍵アイテム作成(encryptedFor 対応) | sync に type 5 が現れる |
| P2L.4 | **bit-for-bit(mbw ≡ rbw)** | 同一アイテムの private_key 復号が一致 |
| P2L.5 | 隔離 vault の実 CLI・agent | ssh-add -l/-T、ssh-keygen -Y verify、Git 署名、lock 後の拒否 |
| P2L.6 | 書き込み・再同期 | 復号値・未編集フィールド・履歴・競合拒否・ゴミ箱・署名鍵失効を独立に観測 |
| P2L.7 | 認証・復元 | アカウント TOTP、未登録との違い、オフライン解錠、オンライン復帰、失効、解除、TLS 拒否 |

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

## 6. モジュールと依存規則

```
src/crypto/      L1 暗号:                       kdf/ encstring/
src/bitwarden/   L2 ドメイン(crypto 依存):     api/ vault/
src/ssh/         L2 agent(crypto 依存):         wire/ msg/ keys/ uds/(C stub 同梱)
src/runtime/     L3 プロセス:                    daemon/ policy/ config/ biometry/
cmd/             L4 エントリ(配線のみ):        mbw/ mbw-agent/ mbw-se-helper/(Swift)
host/            検証(MoonBit .mbtx スクリプト):  verify loop・fixture オラクル(openssl)・[P2L] Vaultwarden
```

- 上位から下位へ依存し、bitwarden ↔ ssh は相互禁止。core は全層可。製品から host を参照しない。
- mooncrypt の直接依存は原則 crypto と ssh/keys のみ。現存する例外は vault の unpad、daemon のメモリ封印と項目 TOTP。テスト用オラクルと区別し、これ以上例外を増やさない。
- 白箱テストは `<名前>_tests.mbt`（通常パッケージ）または `_wbtest.mbt`（テスト専用）、黒箱は `_test.mbt`。テスト専用ヘルパーを公開しない。
- `src/` のライブラリのみ `pkg.generated.mbti` をコミット。`moon info --target native` 後、native 専用の UDS は `_build/native/debug/check/src/ssh/uds/uds.mbti` からコピーし、全ライブラリを CI で照合。実行ファイルの `cmd/`・`host/` は対象外。

## 7. 実装の参照(仕様オラクル)

| 対象 | 参照 |
|---|---|
| Bitwarden プロトコル | doy/rbw の `src/api.rs`(エンドポイント・ヘッダ)、`src/cipherstring.rs`(EncString)、`src/db.rs`(鍵階層)、`src/bin/rbw-agent/ssh_agent.rs`(agent) |
| サーバ側の期待値 | dani-garcia/vaultwarden `src/api/core/ciphers.rs` 等 |
| Touch ID | doy/rbw PR #374(セッションスコープ SE ラップの設計) |
| 暗号 | moonbitstack/mooncrypt(RFC 9106/8018 準拠・Wycheproof 検証済み) |
| 調査資料 | [実装比較](docs/archive/features-matrix.md)、[UX](docs/archive/agent-ux.md)、[初期計画](docs/archive/moonbit-plan.md)、[開発ログ](docs/archive/development-log.md) |
