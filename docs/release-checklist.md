# macOS リリース前チェックリスト

## 1. Darwin ビルドとローカル E2E

Apple Silicon Mac、Xcode Command Line Tools、Nix、Docker（テスト Vaultwarden 用）を使用する。

```sh
nix develop -c moon check --target native --no-mbti --deny-warn
nix develop -c moon test
nix develop -c moon test --target native --deny-warn
nix develop -c moon build cmd/mbw cmd/mbw-agent --target native
nix develop -c moon run --target native host/sign_verify.mbtx
nix develop -c moon run --target native host/validate_plist.mbtx
nix develop -c moon run --release --target native host/vault_cli_e2e.mbtx -- \
  --docker --tls --launchd --simulate-touchid
nix develop -c moon run --release --target native host/vault_cli_e2e.mbtx -- \
  --docker --tls --totp
```

- [ ] 認証アプリのTOTPを**隔離アカウント自体**に設定し、初回の `login` / パスワード `unlock` がコードを要求すること、誤コード・非対話では解錠せず、正しいコードの後だけ通常の署名ができることを確認する。agent再起動後に記憶済みトークンをディスクから復元しない。項目の `--otp` 表示テストで代用しない。
- [ ] HTTPS：未信頼のテストCAは拒否され、`MBW_CA_FILE` で明示したCAでは解錠できる。デフォルトは既定のTLS信頼ストア。証明書検証の無効化はしない。
- [ ] Vaultwardenから読み込んだ鍵をApple標準の `ssh-add -l/-T`、`ssh-keygen -Y sign/verify`、`git commit -S` / `git verify-commit` で検証できる。ロック後は署名できない。
- [ ] 使い捨てLaunchAgentの `bootstrap` / `bootout`、2ソケットの0600、KeepAliveでロック状態に戻ることを確認する。普段のLaunchAgentには触れない。
- [ ] 模擬ヘルパーで、キャンセル後もlocked、ロック後のオフライン再解錠、`sync` の拒否、登録削除と再起動後の再解錠拒否を確認する。これはTouch IDハードウェアの検証ではない。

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

テストが中断されて後片付けを確認できなかった場合は、表示されたスコープで `"$helper" reset <scope>` を実行してからバイナリを削除する。

- [x] 追加署名なしのヘルパーで、鍵作成を承認し、最初の復号をキャンセルすると平文が出ない。次の復号を承認するとバイト列が一致し、テスト鍵の削除後は復号できない。
- [x] `--helper` の実機E2Eで、テスト用の登録・launchdプロセス再起動・キャンセル時の署名拒否・`mbw unlock` によるGit署名・`mbw touchid disable` が通る。
- [ ] Mac本体の再起動は別途確認する。再起動をまたいで残る専用のテストvault・設定ディレクトリ・テストヘルパーを使用する。`mbw touchid enable` で一度だけオンライン登録し、Mac再起動後に `mbw status` が locked を示すこと、`mbw unlock` の承認だけで `git commit -S` と `git verify-commit HEAD` が通ることを確認する。
- [ ] `mbw lock` の後で `mbw unlock` をキャンセルするとロックが維持され、SSH署名が拒否される。`mbw touchid disable` 後はMac再起動後も登録済みと表示されず、Touch IDだけでは署名できない。

指紋セット変更では登録は自動失効しない。失効には `mbw touchid disable` を使う。指紋変更を試す場合は他アプリの鍵に影響しうるため、隔離環境に限る。

## 3. ユーザーのLaunchAgentとGitHub Verified

1. `~/.config/mbw/` を0700で作成し、テストvaultの `config.json` を用意する。信頼できる配置先に `mbw` / `mbw-agent` をインストールする。
2. [`com.mbw.agent.plist`](../cmd/mbw-se-helper/assets/com.mbw.agent.plist) の `ProgramArguments` の先頭を実際の絶対パスに合わせ、`~/Library/LaunchAgents/` へ配置する。`Sockets` と `HOME=~` は追加しない。
3. `launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.mbw.agent.plist"`。停止は `launchctl bootout "gui/$(id -u)/com.mbw.agent"`。`MBW_PASSWORD` をplistに記載しない。
4. GitHubのテスト用リポジトリに限り、vault鍵の**公開鍵**をアカウントに `signing` キーとして登録し、同鍵で署名したテストコミットをpushして `gh api repos/OWNER/REPO/commits/SHA --jq '.commit.verification.verified'` が `true` であることを確認する。認証用のpush鍵とコミット署名鍵は別でもよい。
5. dogfoodingでロック期限、スリープ復帰、再起動、証明書・ネットワークエラーからの復帰、日常の署名操作を確認する。
