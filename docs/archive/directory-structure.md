# mbw ディレクトリ構成 — 設計と成長計画

> 初期の設計案。現在の実装は [architecture.md](../architecture.md) を参照してください。

作成日: 2026-11-28(P1.2 完了時点)
参照実装: yatainc/mcpx(cli/core/native 分離)、riantr/moonbit_openssh(flat src + host 検証)
方針: **ディレクトリツリーがアーキテクチャをそのまま語る。読者は構成を見ただけで
「どこに何があり、何が何に依存するか」を知れる。**

## 1. 最終形(P1 完了時・現時点の確定構成)

```
mbw/
├── AGENTS.md                    仕様の正(要求・受け入れ条件・不変条件・状態ログ)
├── README.md
├── moon.mod                     依存(core/mooncrypt/moonseed のみ)
├── flake.nix                    devshell + (P1.14〜)パッケージビルド
│
├── docs/                        調査・計画(機能表・UX 研究・実装計画・本書)
│   ├── features-matrix.md
│   ├── agent-ux.md
│ ├── moonbit-plan.md
│   └── directory-structure.md
│
├── src/
│   ├── crypto/                  【L1 暗号層】純粋・mooncrypt のみに依存
│   │   ├── kdf/                 prelogin → master key / auth hash / enc-mac
│   │   └── encstring/           EncString 復号・暗号化(type 2/4/6)
│   │
│   ├── bitwarden/               【L2 Bitwarden ドメイン層】crypto に依存
│   │   ├── api/                 REST(prelogin/token/sync/device/refresh の
│   │   │                        リクエスト構築・応答パース。実接続は runtime 経由)
│   │   └── vault/               vault モデル・鍵階層(user key→item key)・SSH 鍵アイテム
│   │
│   ├── ssh/                     【L2 agent 層】crypto に依存・bitwarden 非依存
│   │   ├── wire/                RFC 4251 コーデック(読み取り済み→エンコーダ追加)
│   │   ├── msg/                 ssh-agent プロトコルメッセージ(要求/応答)
│   │   ├── keys/                鍵形式(blob・OpenSSH テキスト・fingerprint)・署名グルー
│   │   └── uds/                 Unix ソケットサーバ(C stub 同梱: uds/uds_native.c)
│   │
│   └── runtime/                 【L3 プロセス層】L1+L2 に依存
│       ├── daemon/              状態機械(locked/unlocked/lock_timeout/grant)・常駐ループ
│       ├── control/             control socket プロトコル(unlock/refresh/lock/status/approve)
│       ├── policy/              自動承認ポリシー(鍵×操作)・承認キュー
│       ├── audit/               append-only 監査ログ
│       ├── config/              JSON 設定・パスワード経路(env/file/stdin)
│       └── biometry/            Touch ID unlock(ECIES 本体。SE ヘルパーは cmd 側)
│
├── cmd/                         【L4 エントリ】ロジック禁止・配線のみ
│   ├── mbw/                     CLI(unlock/lock/status/list-keys/get/approve/audit/preflight)
│   ├── mbw-agent/               デーモン本体(--no-daemonize / launchd 用)
│   └── mbw-se-helper/           Swift SE ヘルパー(darwin ビルドのみ・stdin/stdout IPC)
│
└── host/                        検証(実バイナリを外から叩く。出荷物に含まれない)
    │                               ★ 全部 MoonBit スクリプト(.mbtx、moon run で実行)
    ├── smoke.mbtx                   verify loop #0: 実バイナリの stdout を assert
    ├── gen_kdf_fixture.mbtx         KDF オラクル(openssl kdf PBKDF2/HKDF)・frozen 定数照合
    ├── gen_encstring_fixture.mbtx   EncString オラクル(openssl enc/dgst)・frozen 定数照合
    ├── run-local-vaultwarden.mbtx   [P2L] 127.0.0.1+SQLite で Vaultwarden 起動
    ├── register-test-account.mbtx   [P2L] API 登録(ペイロロード生成は mbw 自身)
    ├── create-sshkey-item.mbtx      [P2L] type 5 アイテム作成(encryptedFor 対応)
    └── verify_*.mbtx                ローカル e2e(ssh-add・ssh-keygen -Y の transcript assert)
```

## 2. 依存規則(読みやすさの本体)

```
L4 cmd      ─────────── 配線のみ。他レイヤの pub API を呼ぶだけ
L3 runtime  ─────────── L1+L2 を自由に使う。他の L3 パッケージへの依存は最小限
L2 bitwarden / ssh ──── L1 のみ。bitwarden ↔ ssh は相互依存禁止
L1 crypto   ─────────── moonbitlang/core + mooncrypt/moonseed のみ。mbw 内レイヤ非依存
```

- **stdlib(core)は全層で可。mooncrypt が入ってよいのは crypto と ssh/keys のみ**(署名)
- 依存方向は常に一方向(下位は上位を知らない)
- 例外を作る場合は AGENTS.md に理由を記録してから

この規則が読みやすさの実体: `src/crypto/kdf` を開いた読者は「ここより下は mooncrypt しかない」
と即断できる。`src/ssh/*` は vault なしでテストできる(agent は鍵バイト列だけを扱い、
Bitwarden を知らない — ゆえに P1.5〜P1.7 がローカル e2e で完結する)。

## 3. パッケージ内の規約

| ファイル | 役割 |
|---|---|
| `<name>.mbt` | 実装。1 パッケージ = 1 つの「名前で言えること」(超えたら分割) |
| `<name>_tests.mbt` | **白箱テスト**(通常パッケージファイル扱い。@hex など fixture 用 import が unused 警告にならない — P1.2 で実証済み) |
| `pkg.generated.mbti` | 生成 API 署名。**コミットする**(レビューで API 面積が見える) |
| `*_native.c` | C stub。使うパッケージに同梱(uds/uds_native.c 等)— 1 対 1 で分かりやすい |
| moon.pkg | import 宣言 + `native_stub` / `targets` |

- テストの黒箱化(`_test.mbt`)は「公開 API だけを使う外部視点のテスト」に使う。
  現状の運用: fixture が @hex を使うため白箱ファイルが主。**黒箱テストは依存警告が出ない
  範囲(依存パッケージ直呼び)で併用**してよい

## 4. 成長シナリオ(どこに何が増えるか)

| 将来の機能 | 追加先 | 備考 |
|---|---|---|
| P1.3 鍵階層 | `src/bitwarden/vault/` | protectedSymmetricKey 復号・org 鍵・type 6 |
| P1.4-7 agent | `src/ssh/{wire,msg,keys,uds}/` | wire は既存 `src/wire` から移動 |
| P1.9 API | `src/bitwarden/api/` | 録音 fixture はテストファイル内 inline(P2L 録音は host/) |
| P1.11-12 | `src/runtime/{daemon,control,policy,audit}/` | |
| P1.13 Touch ID | `src/runtime/biometry/`(ECIES)+ `cmd/mbw-se-helper/`(Swift) | 暗号は Linux VM でテスト可 |
| P2L ローカル e2e | `host/` にスクリプト群 | 実バイナリを外から観測(トランスクリプト assert) |
| M4 MCP インターフェース | `src/runtime/mcp/` | アクションのみ・value-blind。L2 を呼ぶ |
| M4 `run --item` | `src/runtime/run/` | プロセス境界注入(core/async/process) |
| 鍵種追加(ed25519 以外) | `src/ssh/keys/` に 1 ファイル | RSA/ECDSA は mooncrypt にある |
| EncString 型追加(将来 type 7 等) | `src/crypto/encstring/` | |
| db 互換バグ対応(Vaultwarden 追従) | `src/bitwarden/api/` に集約 | 影響範囲がここに閉じる設計 |

**增えないもの**: src 直下にモジュールを置かない(層を必ず経由)。cmd にロジックを
置かない。host/ が出荷バイナリに依存されることはない(逆方向のみ)。

## 5. 現在からの移行(P1.2 時点 → 確定構成)

- `src/wire` → `src/ssh/wire`
- `src/kdf` → `src/crypto/kdf`
- `src/encstring` → `src/crypto/encstring`
- moon.mod の import 表記を `mbw/src/...` に更新(moon.pkg の import も)
- コミットは分割せず一括(移行は機械的・テストが緑なら正しい)

移行コストは今が最小(パッケージ 3 個)。モジュールが 10 個を超えてから層を導入すると
コンフリクト地獄になる — 先人の 26-flat モジュール構成が実例。

## 6. 検討: cmd/ と host/ を src/ 以下に置く案(2026-11-28 検討・却下)

**結論: cmd/ と host/ は root 維持。src/ は「MoonBit モジュールのソース」に意味を限定する。**

### root の 4 名詞が役割分離を表す

```
root = プロジェクト表面(多言語可)
├── src/    MoonBit モジュールだけ。走査すれば必ずコンパイル対象(L1〜L3)
├── cmd/    出荷エントリ(MoonBit + Swift を混在可)
├── host/   外部検証装置(MoonBit .mbtx スクリプト。絶対に出荷物に依存されない)
└── docs/   調査・計画(Markdown)
```

配置そのものが「何がコンパイルされ(src)、何が出荷され(cmd)、何が検証し(host)、
何が背景か(docs)」を語る。src/ に 1 つでも非 MoonBit が混ざるとこの規則が崩れ、
「src/ を走査 = MoonBit モジュール」という探索 heuristic が死ぬ。

### cmd/ を src/cmd/ に移す案 — 却下の決定的理由

1. **mbw-se-helper は Swift**。Swift を src/(MoonBit ソースルート)に置くのは意味矛盾。
   エントリ 3 つを 1 か所に集める方釫と衝突する
2. エコシステム慣行: mcpx の `cli/`、moonbit_openssh の `cmd/` とも root。
   `moon build cmd/mbw` の呼び出し慣行も root 前提
3. 補足: src/ = L1〜L3 のライブラリ、cmd/ = L4 の配線、という分離は健全な
   lib/bin 境界でもある(Cargo の src/bin 方式はあるが、Swift が混ざる本案では
   root の方が一貫する)

なお「src/ = 全コード(L1〜L4)の一軸ストーリー」を好むなら src/cmd/ は成立する
(MoonBit エントリ 2 つだけ移し、Swift を例外扱い)。純粋に好みの範囲であり、
技術的優劣はない — 本プロジェクトは上記 1 の理由で root を選ぶ。

### host/ を src/ に移す案 — 却下

1. host/ は **MoonBit .mbtx スクリプト**(コンパイル产物ではなく `moon run` で都度実行)。
   moon は moon.pkg のないディレクトリをパッケージとして扱わないため src/ でも
   技術的には動くが、「src/ = モジュール(出荷対象)」の意味が壊れる
2. host/ の設計意図は「実バイナリを外から観測する」。モジュールの外に置くことが
   依存方向(host → バイナリ、逆禁止)の表明になる
3. P2L でローカル Vaultwarden 起動・アカウント登録・verify loop が増えるが、
   すべて .mbtx で統一 — スクリプト言語としての MoonBit(moon run)を採用


## 7. host/ のスクリプト規約(.mbtx)

- **言語は MoonBit に統一**(Python/JS/shell 不使用)。実行は `moon run host/<name>.mbtx`
- `.mbtx` 形式: 先頭に `----` で囲んだ import 宣言(front matter)、本体は `fn main` /
  `async fn main`(core/async を import すれば async main 可)
- スクリプトは `@env.exit(1)` で失敗を伝える(verify loop は exit code が契約)
- **独立オラクルは openssl CLI 等の外部バイナリ**(スクリプトから spawn)— 同じ MoonBit
  crypto で自己検証しない。openssl kdf / enc / dgst / pkeyutl で KDF・EncString・RSA を
  全部独立検証できる(Python の役割は openssl に吸収された)
- 注意: core/async は experimental 扱いのため `moon run` が警告を出す(良性)
