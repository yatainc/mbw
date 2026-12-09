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
```

- [ ] HTTPS：未信頼のテストCAは拒否され、`MBW_CA_FILE` で明示したCAでは解錠できる。デフォルトは既定のTLS信頼ストア。証明書検証の無効化はしない。
- [ ] Vaultwardenから読み込んだ鍵をApple標準の `ssh-add -l/-T`、`ssh-keygen -Y sign/verify`、`git commit -S` / `git verify-commit` で検証できる。ロック後は署名できない。
- [ ] 使い捨てLaunchAgentの `bootstrap` / `bootout`、2ソケットの0600、KeepAliveでロック状態に戻ることを確認する。普段のLaunchAgentには触れない。
- [ ] 模擬ヘルパーで、キャンセル後もlocked、ロック後のオフライン再解錠、`sync` の拒否、登録削除と再起動後の再解錠拒否を確認する。これはTouch IDハードウェアの検証ではない。

Linux CI は同じ `.mbtx` を `--simulate-touchid --rbw` で実行する（`--docker` なしで Nix の Vaultwarden を起動）。`--rbw` は隔離した rbw プロファイルで同じテスト鍵の復号バイトを比較し、秘密鍵を出力しない。`--rbw` と `--tls` は別々に実行する。

## 2. Secure Enclave / Touch ID 実機

ログイン中のGUIセッションでTouch IDを登録したMacと、Data Protection KeychainにアクセスできるApple署名IDを使用する。テスト用の鍵は本番用と別。ダミーデータは匿名パイプで往復し、ファイルやターミナルに出さない。

```sh
work=$(mktemp -d)
helper="$work/mbw-se-helper"
swiftc -warnings-as-errors -O -D MBW_SE_TEST -o "$helper" cmd/mbw-se-helper/main.swift
codesign --force --sign '<Apple signing identity>' --identifier com.mbw.se-helper.test \
  --options runtime --entitlements cmd/mbw-se-helper/entitlements.plist "$helper"
codesign --verify --strict "$helper"
nix develop -c moon run --target native host/se_helper_roundtrip.mbtx -- "$helper"
nix develop -c moon run --release --target native host/vault_cli_e2e.mbtx -- \
  --docker --tls --launchd --helper "$helper"
# 単体往復用のテスト鍵を削除する（E2E用の鍵は touchid remove が削除）
"$helper" reset
```

- [ ] 1回目のTouch IDを承認するとバイト列が一致し、次のTouch IDをキャンセルすると平文が出ない。
- [ ] `--helper` のE2Eで、テスト用の登録・launchdプロセス再起動・`mbw unlock` によるSSH署名・`mbw touchid remove` が通る。
- [ ] Mac本体の再起動は別途確認する。再起動をまたいで残る専用のテストvault・設定ディレクトリ・署名済みテストヘルパーを使用する。`mbw touchid setup` で一度だけ登録し、Mac再起動後に `mbw status` が locked を示すこと、`mbw unlock` の承認だけで `git commit -S` と `git verify-commit HEAD` が通ることを確認する。
- [ ] `mbw lock` の後で `mbw unlock` をキャンセルするとロックが維持され、SSH署名が拒否される。`mbw touchid remove` 後はMac再起動後も登録済みと表示されず、Touch IDだけでは署名できない。
- [ ] 指紋セットを変更した専用テスト環境で古いラップの再解錠が失敗する。新しい登録は `mbw touchid setup` で作り直す。
- [ ] `-34018` でKeychainアクセスが拒否された場合は、Apple署名ID・署名識別子・プロビジョニングを確認する。アドホック署名の構文検証は上記実機確認の代替ではない。

## 3. ユーザーのLaunchAgentとGitHub Verified

1. `~/.config/mbw/` を0700で作成し、テストvaultの `config.json` を用意する。信頼できる配置先に `mbw` / `mbw-agent` をインストールする。
2. [`com.mbw.agent.plist`](../cmd/mbw-se-helper/assets/com.mbw.agent.plist) の `ProgramArguments` の先頭を実際の絶対パスに合わせ、`~/Library/LaunchAgents/` へ配置する。`Sockets` と `HOME=~` は追加しない。
3. `launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.mbw.agent.plist"`。停止は `launchctl bootout "gui/$(id -u)/com.mbw.agent"`。`MBW_PASSWORD` をplistに記載しない。
4. GitHubのテスト用リポジトリに限り、vault鍵の**公開鍵**をアカウントに `signing` キーとして登録し、同鍵で署名したテストコミットをpushして `gh api repos/OWNER/REPO/commits/SHA --jq '.commit.verification.verified'` が `true` であることを確認する。認証用のpush鍵とコミット署名鍵は別でもよい。
5. dogfoodingでロック期限、スリープ復帰、再起動、証明書・ネットワークエラーからの復帰、日常の署名操作を確認する。
