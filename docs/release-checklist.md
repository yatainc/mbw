# macOS リリース前チェックリスト

## 検証記録と残件

以下は Apple Silicon Mac での観測結果。下のチェック欄はリリース候補ごとに再実施するための手順で、過去の合格を次のバイナリに引き継がない。

| 対象 | 結果と範囲 |
|---|---|
| v2 製品用 Swift ヘルパー | **実機合格**（macOS 27.2.1）。Command Line Tools で同じソースを別々にビルド。両方ともリンカ署名のみ・Team ID なし、CDHash は異なる。A で wrap、B でキャンセル時の出力なしと 2 回の完全一致を確認。操作担当者が指紋と Mac ログインパスワードの使用を確認。 |
| v2 実機統合 | **実機合格**。隔離 Vaultwarden 1.37.5、HTTPS、一時 launchd ジョブ、製品用ヘルパー。agent 再起動後の locked、キャンセル後の拒否、サーバー停止中の閲覧・項目 OTP・SSH/Git 署名、復帰後のパスワードなしの書き込み・同期、失効後のローカル閲覧とオンライン拒否、登録解除を確認。両認証方式は操作担当者が確認。 |
| リポジトリ整理後の再検証 | **自動検証**。HTTP + rbw、HTTPS + アカウント TOTP、HTTPS + launchd は模擬ヘルパーで合格。これを新しい実機認証の記録には数えない。 |
| Nix 配布版（Apple Silicon、macOS 27.3.1） | CLI・agent・ヘルパーを個別に `--rebuild` して出力一致。隔離 HOME で出力リンクの更新・新 agent の自動起動を確認。`--bin-dir` で HTTP + rbw、HTTPS + TOTP、HTTPS + launchd に合格。OS 認証は模擬。Nix 版ヘルパーはリンカ署名と非対話試験のみ。Linux は flake 評価のみ。 |
| 未確認 | Linux パッケージの実ビルドと実行、Nix 版ヘルパーの実機認証、Mac 本体の再起動、ホスト CI の実行と配布成果物の受け入れ・更新、Gatekeeper、GitHub Verified、常用 LaunchAgent、共有組織の実権限、dogfooding。 |

## 1. Darwin ビルドとローカル E2E

Apple Silicon Mac、Xcode Command Line Tools、Nixを使用する。以下はDockerで隔離Vaultwardenを起動する例。Dockerなしの実行方法は後述。

```sh
nix develop -c moon update
nix develop -c moon fmt --check
nix develop -c moon check --target native --no-mbti --deny-warn
nix develop -c moon test --deny-warn
nix develop -c bash -c 'umask 022; moon test --target native --deny-warn'
nix develop -c bash -c 'umask 077; moon test --target native --deny-warn'
nix develop -c moon build cmd/mbw cmd/mbw-agent --target native
nix develop -c bash -c 'PATH="$PWD/_build/native/debug/build/cmd/mbw:$PATH" moon cram test -- cmd/mbw/item_cli.t'
nix develop -c moon run --target native host/gen_kdf_fixture.mbtx
nix develop -c moon run --target native host/gen_encstring_fixture.mbtx
nix develop -c moon run --target native host/protocol_check.mbtx
nix develop -c moon run --target native host/smoke.mbtx
nix develop -c moon run --target native host/sign_verify.mbtx
nix develop -c moon run --target native host/validate_plist.mbtx
nix develop -c moon run --release --target native host/vault_cli_e2e.mbtx -- \
  --docker --tls --launchd --simulate-touchid
nix develop -c moon run --release --target native host/vault_cli_e2e.mbtx -- \
  --docker --tls --totp --simulate-touchid
```

Dockerを使わない場合はリポジトリ直下で以下を実行する。`flake.lock` と同じnixpkgsからDarwin版のVaultwardenとrbwを一時的にPATHに加え、隔離したループバックサーバーを直接起動する。

```sh
nix shell --impure --expr 'let p = (builtins.getFlake (toString ./.)).inputs.nixpkgs.legacyPackages.aarch64-darwin; in [p.vaultwarden p.rbw]' -c nix develop -c bash
moon run --release --target native host/vault_cli_e2e.mbtx -- --rbw --simulate-touchid
moon run --release --target native host/vault_cli_e2e.mbtx -- --tls --totp --simulate-touchid
moon run --release --target native host/vault_cli_e2e.mbtx -- --tls --launchd --simulate-touchid
```

- [ ] 認証アプリのTOTPを**隔離アカウント自体**に設定し、初回の `login` / パスワード `unlock` がコードを要求すること、誤コード・非対話では解錠せず、正しいコードの後だけ通常の署名ができることを確認する。未登録のagentは再起動後に記憶済みトークンを復元しない。登録済みでもOS認証前は登録から資格情報を取り出さない。項目の `--otp` 表示テストで代用しない。
- [ ] HTTPS：未信頼のテストCAは拒否され、`MBW_CA_FILE` で明示したCAでは解錠できる。デフォルトは既定のTLS信頼ストア。証明書検証の無効化はしない。
- [ ] Vaultwardenから読み込んだ鍵をApple標準の `ssh-add -l/-T`、`ssh-keygen -Y sign/verify`、`git commit -S` / `git verify-commit` で検証できる。ロック後は署名できない。
- [ ] 使い捨てLaunchAgentの `bootstrap` / `bootout`、2ソケットの0600、KeepAliveでロック状態に戻ることを確認する。普段のLaunchAgentには触れない。
- [ ] 模擬ヘルパーで、キャンセル後もlocked、ロック後のオフライン閲覧・署名、サーバーセッションを復元しての `sync`・書き込み、再ログイン要求後もローカル閲覧可能、登録削除と再起動後の再解錠拒否を確認する。これはTouch IDハードウェアの検証ではない。

Linux CI は同じ `.mbtx` を `--simulate-touchid --rbw` で実行する（`--docker` なしで Nix の Vaultwarden を起動）。`--rbw` は隔離した rbw プロファイルで同じテスト鍵の復号バイトを比較し、秘密鍵を出力しない。`--rbw` と `--tls` は別々に実行する。

### Nix 配布バイナリ

リポジトリ直下で `nix build`。上の Docker なしの開発シェルで次を実行する。`--bin-dir` は CLI と agent の再ビルドを省略し、指定ディレクトリにない場合は失敗する。テスト用プログラムは別途ビルドする。

```sh
moon run --target native host/smoke.mbtx -- --bin-dir result/bin
moon run --target native host/se_helper_roundtrip.mbtx -- "$PWD/result/bin/mbw-se-helper" --noninteractive
moon run --release --target native host/vault_cli_e2e.mbtx -- --bin-dir result/bin --rbw --simulate-touchid
moon run --release --target native host/vault_cli_e2e.mbtx -- --bin-dir result/bin --tls --totp --simulate-touchid
moon run --release --target native host/vault_cli_e2e.mbtx -- --bin-dir result/bin --tls --launchd --simulate-touchid
```

- [ ] 専用の HOME と出力リンクで [インストールと更新](installation.md#nix-package) を試す。上書き前に agent を停止し、切替後は新しいストアの agent が起動することを確認する。
- [ ] 実機認証は下記 §2 と同様に、最後のコマンドの `--simulate-touchid` を `--helper "$PWD/result/bin/mbw-se-helper"` に替えて別途確認する。手動ビルド版の合格とは区別する。

## 2. Secure Enclave / Touch ID 実機

Touch IDを登録済みのMacのGUIセッションで実行する。Command Line Toolsだけでビルドし、明示的なコード署名はせず出力をそのまま使う。Appleの開発者証明書とプロビジョニングは不要。テスト用の鍵は本番用と別。ダミーデータは匿名パイプで往復し、ファイルやターミナルに出さない。

§1 の Docker なしの Nix シェル内で実行。Docker を使う場合は `nix develop -c bash` に入り、最後のコマンドに `--docker` を追加する。両試験とも **キャンセル → 指紋 → Mac ログインパスワード** の順で操作する。macOS がどの方式を使ったかはプログラムではなく操作担当者が確認する。

```sh
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  mkdir "$work/a" "$work/b"
  helper="$work/a/mbw-se-helper"
  other="$work/b/mbw-se-helper"
  # Swift のビルドだけ Nix の SDK 指定を外し、Mac の Command Line Tools を使う。
  env -u DEVELOPER_DIR -u SDKROOT /usr/bin/swiftc -warnings-as-errors -O -o "$helper" cmd/mbw-se-helper/main.swift
  env -u DEVELOPER_DIR -u SDKROOT /usr/bin/swiftc -warnings-as-errors -O -module-name mbw_helper_next -o "$other" cmd/mbw-se-helper/main.swift
  moon run --target native host/se_helper_roundtrip.mbtx -- "$helper" --unwrap-helper "$other"
  moon run --release --target native host/vault_cli_e2e.mbtx -- --tls --launchd --helper "$helper"
)
```

テストには実vaultを使わない。CryptoKit鍵のdataRepresentationを含む試験登録ファイルとコピーは使用後に削除する。`reset` によるバックアップの失効はできない。

- [ ] 製品ヘルパーでキャンセル時に平文が出ず、指紋・Macのログインパスワードの両方で同じ平文を復号できる。macOSの確認画面以外にMacのパスワードを入力しない。
- [ ] `--helper` 実機E2Eで登録・launchdプロセス再起動・キャンセル時の拒否・閲覧/署名/同期・登録解除を確認。旧CTK版の合格記録はCryptoKit版の合格記録として扱わない。
- [ ] 同じCPU向けの信頼できるmacOS CI成果物をこのMacに取得し、`shasum -a 256 -c mbw-se-helper.sha256` → 展開。再ビルド・再署名をせず受取側で新規登録と復号を確認する。次版に入れ替えた復号も別途検証。隔離属性を消さずGatekeeperによる配布時の判定と、実行後のSE認証を分けて記録する。
- [ ] Mac本体の再起動は別途確認する。再起動後も残る専用のテストvault・設定・ヘルパーを使い、`mbw touchid enable` で一度だけオンライン登録する。再起動後、テスト用agentの起動直後に `mbw status` が locked を示すこと。サーバー停止中に `mbw unlock` のOS承認だけで閲覧・項目OTP・`git commit -S` と `git verify-commit HEAD` が通り、復帰後に有効なrefresh tokenで同期・書き込みできることを確認する。
- [ ] `mbw lock` の後で `mbw unlock` をキャンセルするとロックが維持され、SSH署名が拒否される。`mbw touchid disable` 後はMac再起動後も登録済みと表示されず、Touch IDだけでは署名できない。

指紋セット変更では登録は自動失効しない。失効には `mbw touchid disable` を使う。指紋変更を試す場合は他アプリの鍵に影響しうるため、隔離環境に限る。

## 3. ユーザーのLaunchAgentとGitHub Verified

1. `~/.config/mbw/` を0700で作成し、テストvaultの `config.json` を用意する。信頼できる配置先に `mbw` / `mbw-agent` をインストールする。
2. [`com.mbw.agent.plist`](../cmd/mbw-se-helper/assets/com.mbw.agent.plist) の `ProgramArguments` の先頭を実際の絶対パスに合わせ、`~/Library/LaunchAgents/` へ配置する。`Sockets` と `HOME=~` は追加しない。
3. `launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.mbw.agent.plist"`。停止は `launchctl bootout "gui/$(id -u)/com.mbw.agent"`。`MBW_PASSWORD` をplistに記載しない。
4. GitHubのテスト用リポジトリに限り、vault鍵の**公開鍵**をアカウントに `signing` キーとして登録し、同鍵で署名したテストコミットをpushして `gh api repos/OWNER/REPO/commits/SHA --jq '.commit.verification.verified'` が `true` であることを確認する。認証用のpush鍵とコミット署名鍵は別でもよい。
5. dogfoodingでロック期限、スリープ復帰、再起動、証明書・ネットワークエラーからの復帰、日常の署名操作を確認する。
