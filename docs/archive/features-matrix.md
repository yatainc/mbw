# Bitwarden CLI 系 3 実装 機能比較表(自作ツール要件叩き台)

> 初期調査時の比較です。現在の仕様は [AGENTS.md](../../AGENTS.md) を参照してください。

調査日: 2026-11-28 / 調査対象: 公式 bw CLI (cli-v2026.11.0), rbw 1.15.0, kierandrewett/bitwarden-ssh-agent (2026-07)

## A. 認証・セッション

| 機能 | bw 公式 | rbw | kierandrewett |
|---|---|---|---|
| ログイン方式: email+パスワード | ✅ | ✅ | —(bw に委譲) |
| ログイン方式: API key(client_id/secret) | ✅ `login --apikey` + env | ✅ `register`(公式サーバーBOT検出対策で必須) | ✅ `bw login --apikey` を内部実行 |
| ログイン方式: SSO | ✅ `login --sso`(ブラウザ) | ✅ `sso_id` | ❌ |
| 2FA: TOTP / Email / Yubico OTP | ✅ 3種とも | ✅ 3種とも | ✅(API key 認証なので2FA回避) |
| 2FA: FIDO2 / Duo / Passkey | ❌(API key で回避せよ) | ❌ | —(同左) |
| デバイス登録 | ✅ 自動 | ✅ `register`(手動) | ✅ bw 経由 |
| セッションモデル | ❌ ステートレス(BW_SESSION を都度渡す。ターミナル跨ぎ不可) | ✅ agent 常駐・状態保持 | ✅ daemon 常駐 |
| unlock のパスワード入力 | ✅ **`--passwordenv` / `--passwordfile`**(headless 可) | ⚠️ pinentry のみ(TTY/GUI 必須) | ✅ control socket 経由 `unlock` コマンド + **systemd credential 暗号化**で auto-unlock |
| refresh token 永続化 | ✅ | ⚠️ 脆弱(#378 未解決: サーバ側失効で謎エラー) | ✅ bw に依存 |
| self-hosted / bitwarden.eu | ✅ `config server` | ✅ base_url/identity_url/ui_url/notifications_url + **クライアント証明書** | ✅ config.toml の server URL |
| 複数アカウント/プロファイル | ✅ APPDATA_DIR 切替 | ✅ RBW_PROFILE(プロファイルごとに agent 分離) | ❌ 単一ユーザー前提 |

## B. Vault 読み取り

| 機能 | bw 公式 | rbw | kierandrewett |
|---|---|---|---|
| sync(手動) | ✅ | ✅ | ✅(bw 経由) |
| バックグラウンド自動 sync | ❌ | ✅ sync_interval + **通知(WebSocket)プッシュ sync** | ❌(daemon 起動時のみ) |
| vault をディスクに暗号キャッシュ | ✅ data.json | ✅ | —(bw の data.json) |
| list / get / 検索 | ✅ get/list + --search + フィルタ(folderid 等) | ✅ list/get/search(名前/UUID/URL 一致) | —(SSH 鍵のみ・内部的) |
| JSON raw 出力 | ✅ | ✅ `--raw` | — |
| アイテム種別 | ✅ 全種(Login/Note/Card/Identity/**SSH Key**) | ✅ 全種(SSH Key は 1.14+) | —(SSH Key のみ) |
| SSH 鍵フィールド取得 | ✅ item JSON 経由 | ✅ `--field=private_key/public_key/fingerprint` | ✅(内部で解析) |
| org アイテム復号 | ✅ | ✅(org 鍵復号。org 管理 API は PR 未統合) | — |
| 個別アイテム暗号鍵(type 6) | ✅ | ✅(1.12+) | —(bw 経由) |
| TOTP 表示 | ✅ `get totp` | ✅ `rbw code`(SHA256/512, Steam) | ❌ |
| attachment | ✅ get/create | ❌(PR #389 未統合) | ❌ |
| クリップボード | ❌ | ✅ `--clipboard`(Wayland 対応) | ❌ |
| その他 | ✅ report(password-health+HIBP), Send, export/import, `serve`(ローカル REST API), template | ❌ ほぼなし | ❌ |

## C. Vault 書き込み

| 機能 | bw 公式 | rbw | kierandrewett |
|---|---|---|---|
| 項目作成/編集/削除 | ✅ create/edit/delete(template+jq+encode 流儀) | ✅ add/generate/edit/remove（1.15.0にrestoreはない。Vaultwarden 1.37系への新規登録にはencryptedForが必要） | ❌(読み取り専用) |
| SSH 鍵の vault 登録 | ✅(type=5 で create) | ❌ `add` はログイン項目のみ | ✅ **`import`: ~/.ssh の既存鍵をスキャン→vault に取込み**(stdin 経由・dry-run 付き) |
| 鍵のホットリロード | — | ✅(sync で自動) | ✅ `refresh` コマンド(control socket・再起動不要) |

## D. SSH agent・署名

| 機能 | bw 公式 | rbw | kierandrewett |
|---|---|---|---|
| ssh-agent サーブ | ❌(デスクトップアプリのみ) | ✅ rbw-agent 内蔵 | ✅ それ専用 |
| 対応鍵種 | — | ✅ Ed25519 + RSA(SHA2) | ✅ Ed25519 + RSA(SHA2のみ・SHA-1 拒否) |
| git コミット署名(ssh-keygen -Y sign) | — | ✅(SSH_AUTH_SOCK 経由) | ✅(同) |
| agent forwarding | — | ✅(ドキュメント明記) | —(プロトコル上は透過、明記なし) |
| 遅延 unlock(署名要求時にプロンプト) | — | ❌(#353 未解決: ロック中は署名失敗) | ⚠️ unlock は明示コマンド(control socket) |
| 再ロック | —(lock コマンドで手動) | ✅ lock_timeout(既定3600s) | ❌ **daemon 寿命まで保持**(無タイマー) |
| SSH 接続認証 | — | ✅ | ✅ |

## E. headless・運用適性

| 機能 | bw 公式 | rbw | kierandrewett |
|---|---|---|---|
| ランタイム依存 | ⚠️ Node.js(npm)またはネイティブ実行ファイル(大) | ✅ 小さい静的 Rust バイナリ | ⚠️ Rust バイナリ + **bw CLI(Node)必須** |
| デーモン方式 | —(都度起動) | ✅ agent 自動 spawn(クライアントから) + `--no-daemonize`(systemd 用) | ✅ systemd --user ユニット同梱 |
| TTY 要否 | ⚠️ passwordenv/file なら不要 | ⚠️ pinentry に TTY/GUI 必要(カスタム pinentry スクリプトで回避可) | ✅ TTY 不要(ask-password は TTY ある時のみ) |
| setup コマンド | — | —(手順は手動) | ✅ **対話 setup**(bw インストール/API key 検証/config/systemd/SSH_AUTH_SOCK 行の出力まで一括) |
| git credential helper | — | ✅ git-credential-rbw | ❌ |
| 秘密のメモリ保護 | ❌(Node) | ✅ mlock・ptrace 無効・コアダンプ無効 | ✅ secrecy/zeroize・秘密は argv/env/log に出さない |
| 鍵のディスク永続化 | ✅(data.json に暗号 vault) | ✅(キャッシュ。秘密鍵は復号状態で落ちない) | —(bw 依存) |

## F. 保守性(2026-11 時点)

| | bw 公式 | rbw | kierandrewett |
|---|---|---|---|
| 保守主体 | Bitwarden 社・活発(cli-v2026.11.0) | 個人・**ドーマント**(最終コミット 2025-12-31、PR 14本+積読、RUSTSEC 修正未マージ) | 個人・若い(2026-07〜、56コミット) |
| Vaultwarden 互換 | ⚠️ 非公式サポート | ⚠️ 読み取りOK・書き込み422・email 2FA 届かない報告 | ✅(読み取りのみなので) |

---

## 自作ツール(MoonBit, headless 署名エージェント)機能要求叩き台

### MVP(必須)

1. **ログイン: API key 認証のみ**(client_id/secret は env または config。TOTP 2FA は環境変数で渡せる)
   - 2FA は TOTP のみ対応。API key 認証は 2FA 回避兼 BOT 検出対策(bw/rbw/kier の 3 実装が全てこの路線)
2. **unlock: master password は env / ファイル / stdin の 3 経路** — pinentry プロトコルは実装しない(bw の `--passwordenv/--passwordfile` を正式採用。rbw 最大の headless 弱点を最初から排除)
3. **初期設計は読み取り専用**。現行の書き込み操作は [AGENTS.md §2](../../AGENTS.md)、参照実装との差分は [vault-writes.md](../vault-writes.md)。
4. **SSH 鍵アイテム対応**: private_key / public_key / fingerprint の復号と取得(`get sshkey <name>` + `--raw`)
5. **ssh-agent サーブ**: Unix ソケット、標準プロトコル、Ed25519 + RSA-SHA2 署名(SHA-1 拒否)、ssh-add / ssh-keygen -Y sign / ssh 認証が通ること
6. **デーモン**: `--no-daemonize`(systemd --user 用)とフォアグラウンド両対応。`refresh` 相当のホットリロード(control socket)は kierandrewett 方式を採用
7. **lock_timeout**(再ロック)+ **refresh token の永続化と明確なエラー**(rbw #342/#378 の教訓)
8. **設定**: 単一 TOML(base_url, email, timeouts, socket path)。Vaultwarden / bitwarden.com 両対応。**クライアントバージョンは新しめを広告**(SSH 鍵 gating 回避)
9. **セキュリティ規律**: 秘密は argv/ログに出さない。ファイルは 0600。復号済み秘密鍵はメモリのみ。可能なら drop 時ゼロ化

### 意図的に落とす(MVP 外)

- pinentry、SSO、FIDO2/Duo、複数プロファイル、バックグラウンド通知 sync(ポーリングのみ)、attachment、TOTP 項目表示、Send、report、export/import、クリップボード、org 管理操作
- 一括import・完全削除など、`add` / `edit` / `remove` の範囲外の書き込み

### 未決定(実装前に決める)

| 決定事項 | 選択肢 |
|---|---|
| 遅延 unlock(署名要求時に env 参照) | (a) 明示 unlock コマンドのみ(kier 流・安全) / (b) env に password があれば lazy(bw 流・便利) |
| vault のディスクキャッシュ | (a) 毎 unlock 時 sync(単純・漏洩面積最小) / (b) 暗号キャッシュ(再起動高速) |
| 複数 SSH 鍵アイテム | MVP から複数対応? or 1 鍵固定? |
| git credential helper | 含める?(rbw 由来・vault の GitHub PAT も統合できる) |
| systemd ユニットの同梱 | 同梱 or ドキュメントのみ |

### 品質ゲート(dog fooding 判定)

- M0: rbw が復号した既知平文と bit-for-bit 一致
- M1: `ssh-add -l` に vault の鍵が並ぶ
- M2: テストコミットが GitHub で Verified、`ssh -T git@github.com` 認証成功
- 継続: この VM で自身の git 署名を 1 ヶ月通す
