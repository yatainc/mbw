# 1Password を参考にした agent 対応 UX 検討(自作 MoonBit Bitwarden SSH-agent 向け)

> 過去の提案。コマンド例は現行 CLI と異なります。[利用手順](../../README.md)を参照してください。

調査日: 2026-11-28
出典: 1Password for Agents(2026-10 発表)/ Anthropic 提携(2026-07)/ Privileged Access / Environments / SSH Agent docs / "security principles guiding 1Password's approach to AI"

## 1. 1Password の哲学(核となる一文)

> "The answer isn't handing agents your secrets. It is to let a user give an agent permission to **use** a credential without letting the agent **see** it. Claude knows it used your login; it does not need the password or one-time code in its context."
> — Nancy Wang, CTO 1Password(2026-07 Anthropic 提携発表)

**ブローカーモデル**: エージェントは「行動」を要求し、ブローカー(1Password)が秘密を使って実行し、結果だけを返す。秘密はモデルのコンテキストに入らない。

## 2. 1Password の 4 原則(AI 向けセキュリティ)

| 原則 | 1Password の実装 |
|---|---|
| **秘密は秘密のまま** | 生の資格情報は LLM コンテキスト・プロンプト・設定ファイルに出ない |
| **決定論的な承認** | チャット上の「〜を許可して」ではなく、**ネイティブな OS/アプリの承認プロンプト**(何を・誰に・どの権限を与えるか明示)。LLM は曖昧なチャットで X を要求しながら Y を奪う可能性があるため |
| **監査可能性** | 全ての使用が記録される |
| **最小権限** | 必要なその 1 項目のみ。常時アクセスなし(Privileged Access = standing access の排除・JIT) |

## 3. 1Password の具体的 UX パターン

| パターン | 1Password での実装 |
|---|---|
| リクエスト単位の承認 | SSH agent: 署名要求のたびに**要求元アプリ名+鍵名**を示すプロンプト、Touch ID/Windows Hello で承認。設定で自動承認可否を切替 |
| アプリ識別 | 「どのアプリが要求したか」を表示(1Password がプロセスを識別) |
| 時間制限付き権限 | 承認は一定時間で失効・都度再承認 |
| プロセス境界での秘密注入 | `op run --environment <id> -- <cmd>`: MCP サーバー等の起動時に CLI が vault から解決して**子プロセスの環境変数にのみ注入**。mcp.json 等の設定ファイルに平文を出さない |
| MCP データチャネルに秘密を流さない | MCP の data channel では資格情報を渡さず、auth channel(OAuth)か専用ブローカーで |
| agent 実行前の検証フック | AI コーディングエージェントがシェルコマンドを実行する**前に** .env が正しく設定されているか検証し、不正なら**実行をブロック**して修正手順をエージェントに提示 |
| 統合プラグイン | Cursor プラグイン = 検証フック + agent skill + MCP 設定を同梱 |

## 4. 自作 headless ツールへの翻訳

GUI のない VM での 1Password 相当 UX:

| 1Password パターン | headless 翻訳(自作ツール) | 実装手段 |
|---|---|---|
| ネイティブ承認プロンプト | **決定論的な承認要求**: `approve <request-id>` コントロールコマンド + 要求内容の一行表示(要求元プロセス・鍵・操作)。承認はチャット/LLM 経由では行わない | control socket(kierandrewett 方式を拡張) |
| アプリ識別 | **SO_PEERCRED で要求プロセスを特定**(pid → /proc/<pid>/comm, cmdline)し、「process git (pid 1234) wants key 'git-sign' to sign」の形式で表示 | Unix socket 標準機能。headless 版 app-identity |
| リクエスト単位承認 + 自動承認設定 | ポリシー TOML: 一致する(鍵・操作・プロセス)は自動承認、それ以外は承認要求を発行して待機/拒否 | `[[policy]] key=..., op="sign", process="git", auto=true` |
| 時間制限付き権限 | unlock は既定で lock_timeout で失効 + **grant は鍵アイテム単位で列挙**(vault 全体復号ではない) | unlock 時に鍵リストを指定 |
| 監査 | append-only の監査ログ: 時刻・peer pid/comm・鍵・操作・承認方法(自動/手動)・結果 | ~/.local/state/<tool>/audit.log。承認 UI の情報源を兼ねる |
| 秘密はエージェントに見せない | **private_key はソケット経由での署名にのみ使用**。CLI/MCP で出力できるのは public_key/fingerprint のみ(value-blind) | 設計で保証(読み取り専用 + 出力制限) |
| プロセス境界での注入 | (将来) `run --item <name> -- <cmd>`: 子プロセス環境変数にのみ注入 — この VM の mcpx `mcp.jsonc` の `${KAMUI_CODE_PASS_KEY}` 平文 env を置き換えられる | spawn + env 注入 |
| 実行前フック | `preflight` コマンド: 「unlock 済みか・鍵が存在するか」を確認し、エージェントのワークフロー開始前に失敗を早期化(エラー+修正手順を決定論的に返す) | status チェック + exit code |

## 5. 提案する UX(コマンド面)

```
mbw unlock --keys git-sign              # master pw は env/file/stdin。鍵を列挙して grant
mbw status                              # unlock 状態・grant 中の鍵・直近の要求
mbw list-keys                           # 公開鍵・fingerprint のみ一覧
mbw approve <request-id>                # 保留中の署名要求を承認(ログに記録)
mbw audit --tail                        # 監査ログ
mbw lock                                # 即時失効
# ssh-agent ソケットは従来どおり(git 署名・ssh 認証は透過)
# macOS: unlock 時に Touch ID(SE ラップ)で再解錠可能(master password はセッション初回のみ)
```

デフォルトポリシー例:

```toml
[[policy]]
key = "git-sign"
op = "sign"            # sign のみ。read/expose は存在しない
process = ["git", "ssh", "ssh-keygen"]
auto = true            # git のコミット署名は自動承認

# 上記以外の鍵・プロセスは全て承認要求 → approve まで保留
```

## 6. features-matrix.md の未決定 5 件への影響

| 未決定 | この検討からの示唆 |
|---|---|
| 遅延 unlock | **(a) 明示 unlock のまま**。「承認」と「unlock」を分離し、承認側に policy を置く。lazy unlock は承認をチャット/環境変数経由にさせるため 1Password 原則と相性が悪い |
| vault ディスクキャッシュ | 変更なし(セキュリティ面積優先で (a)) |
| 複数 SSH 鍵 | **複数対応を推奨に格上げ** — grant を「鍵の列挙」にすると、複数鍵=最小権限の表現手段になる |
| git credential helper | MCP/注入(run --item)と役割が被る。MVP は外し、run --item に一本化する方向 |
| systemd ユニット同梱 | 変更なし(同梱推奨 — headless の前提) |

## 7. 新規追加要件(MVP に上げる価値あり)

1. **SO_PEERCRED による要求元プロセス識別**(全署名要求)
2. **監査ログ**(append-only・全要求を記録)
3. **ポリシーによる自動承認 / 承認要求の 2 段フロー**(approve コマンド)
4. **private_key の非出力保証**(CLI・MCP のどこにも出力パスを作らない)

この 4 点はコストが小さく(1〜2k 行に満たない)、「rbw/kierandrewett には無く 1Password にはある」差別化そのもの。
