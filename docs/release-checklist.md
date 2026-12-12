# macOS リリース前チェックリスト

## 1. Darwin ビルドとローカル E2E

Apple Silicon Mac、Xcode Command Line Tools、Nixを使用する。以下はDockerで隔離Vaultwardenを起動する例。Dockerなしの実行方法は後述。

```sh
nix develop -c moon check --target native --no-mbti --deny-warn
nix develop -c moon test
nix develop -c moon test --target native --deny-warn
nix develop -c moon build cmd/mbw cmd/mbw-agent --target native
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

## 2. Secure Enclave / Touch ID 実機

Touch IDを登録済みのMacのGUIセッションで実行する。Command Line Toolsだけでビルドし、明示的なコード署名はせず出力をそのまま使う。Appleの開発者証明書とプロビジョニングは不要。テスト用の鍵は本番用と別。ダミーデータは匿名パイプで往復し、ファイルやターミナルに出さない。

```sh
work=$(mktemp -d)
helper="$work/mbw-se-helper"
swiftc -warnings-as-errors -O -D MBW_SE_TEST -o "$helper" cmd/mbw-se-helper/main.swift
nix develop -c moon run --target native host/se_helper_roundtrip.mbtx -- "$helper" &&
  nix develop -c moon run --release --target native host/vault_cli_e2e.mbtx -- \
    --docker --tls --launchd --helper "$helper" &&
  rm -f "$helper" && rmdir "$work"
```

テストには実vaultを使わない。CryptoKit鍵のdataRepresentationを含む試験登録ファイルとコピーは使用後に削除する。`reset` によるバックアップの失効はできない。

- [ ] 製品ヘルパーでキャンセル時に平文が出ず、指紋・Macのログインパスワードの両方で同じ平文を復号できる。macOSの確認画面以外にMacのパスワードを入力しない。
- [ ] `--helper` 実機E2Eで登録・launchdプロセス再起動・キャンセル時の拒否・閲覧/署名/同期・登録解除を確認。旧CTK版の合格記録はCryptoKit版の合格記録として扱わない。
- [ ] 同じCPU向けの信頼できるmacOS CI成果物をこのMacに取得し、`shasum -a 256 -c mbw-se-helper.sha256` → 展開。再ビルド・再署名をせず受取側で新規登録と復号を確認する。次版に入れ替えた復号も別途検証。隔離属性を消さずGatekeeperによる配布時の判定と、実行後のSE認証を分けて記録する。
- [ ] Mac本体の再起動は別途確認する。再起動をまたいで残る専用のテストvault・設定ディレクトリ・テストヘルパーを使用する。`mbw touchid enable` で一度だけオンライン登録し、Mac再起動後に `mbw status` が locked を示すこと、`mbw unlock` の承認だけで `git commit -S` と `git verify-commit HEAD` が通ることを確認する。
- [ ] `mbw lock` の後で `mbw unlock` をキャンセルするとロックが維持され、SSH署名が拒否される。`mbw touchid disable` 後はMac再起動後も登録済みと表示されず、Touch IDだけでは署名できない。

指紋セット変更では登録は自動失効しない。失効には `mbw touchid disable` を使う。指紋変更を試す場合は他アプリの鍵に影響しうるため、隔離環境に限る。

## 3. ユーザーのLaunchAgentとGitHub Verified

1. `~/.config/mbw/` を0700で作成し、テストvaultの `config.json` を用意する。信頼できる配置先に `mbw` / `mbw-agent` をインストールする。
2. [`com.mbw.agent.plist`](../cmd/mbw-se-helper/assets/com.mbw.agent.plist) の `ProgramArguments` の先頭を実際の絶対パスに合わせ、`~/Library/LaunchAgents/` へ配置する。`Sockets` と `HOME=~` は追加しない。
3. `launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.mbw.agent.plist"`。停止は `launchctl bootout "gui/$(id -u)/com.mbw.agent"`。`MBW_PASSWORD` をplistに記載しない。
4. GitHubのテスト用リポジトリに限り、vault鍵の**公開鍵**をアカウントに `signing` キーとして登録し、同鍵で署名したテストコミットをpushして `gh api repos/OWNER/REPO/commits/SHA --jq '.commit.verification.verified'` が `true` であることを確認する。認証用のpush鍵とコミット署名鍵は別でもよい。
5. dogfoodingでロック期限、スリープ復帰、再起動、証明書・ネットワークエラーからの復帰、日常の署名操作を確認する。
