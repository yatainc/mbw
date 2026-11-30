# mbw リリース前チェックリスト

リリース前に実行する手動確認項目。CIで自動検証できない部分(SE/Touch ID/Mac実機)を補完する。

## 前提

- CI(Linux + macOS)が全て PASS していること
- テスト: `moon test` (104 wasm + 105 native) 全緑
- E2E: agent_e2e + vault_e2e + sign_verify + protocol_check + rbw_bitforbit 全 PASS

## 1. Swift helper: SE鍵生成・Touch ID (Mac実機のみ)

```bash
# ビルド
cd cmd/mbw-se-helper
swiftc -O -o /tmp/mbw-se-helper main.swift
codesign --force --sign "Developer ID Application: <YOUR_NAME>" \
  --entitlements entitlements.plist --options runtime /tmp/mbw-se-helper

# ① SE鍵ペア生成 (Touch ID不要)
PUB=$(/tmp/mbw-se-helper generate)
echo "SE public key: $PUB"
# 期待: base64エンコードされた公開鍵(60文字以上)
# 失敗した場合: "SE key not found" / "create-key: ..." エラー

# ② Wrap (公開鍵操作、Touch ID不要)
TEST=$(echo -n "release-test" | base64)
SEALED=$(/tmp/mbw-se-helper wrap "$PUB" "$TEST")
# 期待: base64エンコードされた暗号文(100文字以上)

# ③ Unwrap (★ Touch ID プロンプトが表示される ★)
UNSEALED=$(echo "$SEALED" | /tmp/mbw-se-helper unwrap)
# 期待: Touch IDダイアログが表示され、指紋認証後に元データが復号される
# 確認: "$TEST" == "$UNSEALED" であること
```

### チェック項目
- [ ] `generate` が成功し、公開鍵が返される
- [ ] `wrap` が成功し、暗号文が返される
- [ ] `unwrap` で **Touch ID プロンプトが表示される**
- [ ] 指紋認証後に平文が正しく復号される
- [ ] Touch ID をキャンセルした場合、エラーで終了する(ハングしない)
- [ ] Touch ID を3回失敗した場合、パスワードフォールバックに切り替わる

## 2. mbw-agent: vault unlock + Touch ID (Mac実機)

```bash
# agent起動
mbw-agent &
sleep 2

# Unlock (SE + Touch ID経路 — P2E実装後)
MBW_PASSWORD=<password> mbw unlock
# または (P2E実装後): mbw unlock --touchid
# 期待: Touch ID 1回でvaultがunlockされる

# 以降の操作はlock_timeoutまでTouch IDなし
mbw password <item-name>
mbw totp <item-name>
mbw status
```

### チェック項目
- [ ] `mbw unlock` がTouch ID経由で動作する(パスワード不要)
- [ ] unlock後、`mbw password X` が即座に動作する(Touch ID再要求なし)
- [ ] `lock_timeout` 経過後に自動lockされる
- [ ] lock後にSSH接続が拒否される(`ssh-add -l` が失敗)

## 3. SSH署名: vault鍵でのgitコミット署名 (Mac実機)

```bash
# SSH_AUTH_SOCK設定
export SSH_AUTH_SOCK=~/.config/mbw/agent.sock

# 署名テスト
echo "release check" > /tmp/release_test.txt
ssh-keygen -Y sign -f <vault-pubkey-file> -I test -n file /tmp/release_test.txt

# 検証
ssh-keygen -Y verify -f allowed_signers -I test -n file \
  -s /tmp/release_test.txt.sig < /tmp/release_test.txt
```

### チェック項目
- [ ] vault内のSSH鍵で`ssh-keygen -Y sign`が成功する
- [ ] 署名が`ssh-keygen -Y verify`で検証される
- [ ] `git commit -S` でコミット署名ができる

## 4. launchd: 自動起動・KeepAlive (Mac実機)

```bash
# plistインストール
cp cmd/mbw-se-helper/assets/com.mbw.agent.plist \
   ~/Library/LaunchAgents/com.mbw.agent.plist
# ProgramArgumentsのパスを実際のインストール先に修正

# ロード
launchctl load ~/Library/LaunchAgents/com.mbw.agent.plist

# 確認
sleep 3
launchctl list | grep com.mbw.agent
# 期待: PIDが表示される(起動している)

# ソケット確認
ls -la ~/.config/mbw/agent.sock
# 期待: srw------- (0600)

# KeepAlive確認(プロセスkill後の自動復帰)
kill $(launchctl list | grep com.mbw.agent | awk '{print $1}')
sleep 3
launchctl list | grep com.mbw.agent
# 期待: 新しいPIDで再起動されている

# アンロード
launchctl unload ~/Library/LaunchAgents/com.mbw.agent.plist
```

### チェック項目
- [ ] `launchctl load` でagentが起動する
- [ ] agent socket (0600) が作成される
- [ ] プロセスkill後、KeepAliveで自動復帰する
- [ ] `launchctl unload` で正常停止する
- [ ] 再起動後にSSH鍵がserveされる(vault unlockが必要)

## 5. GitHub Verified (外部、1回のみ)

```bash
# 公開鍵をGitHubに登録
gh ssh-key add -t "mbw signing" < <(mbw pubkey <key-name>)

# 署名コミットをpush
git commit -S -m "test: signed commit"
git push

# GitHubでVerifiedバッジを確認
gh api repos/{owner}/{repo}/commits/{sha} --jq '.commit.verification'
```

### チェック項目
- [ ] GitHubにsigning keyが登録される
- [ ] 署名コミットに **Verified** バッジが付く
- [ ] `verification.verified == true` がAPIから返る

## 6. パフォーマンス・メモリ (Mac実機)

```bash
# agent起動後のメモリ使用量
ps aux | grep mbw-agent | grep -v grep | awk '{print "RSS: " $6/1024 " MB"}'
# 期待: < 10 MB (locked時 ~3MB, unlocked時 ~5MB)

# unlock速度
time (MBW_PASSWORD=<pw> mbw unlock)
# 期待: < 2秒 (KDF含む、ローカルVaultwardenの場合)

# 署名レイテンシ
time (ssh-keygen -Y sign -f <pubkey> -I test -n file <file>)
# 期待: < 100ms (1回あたり)
```

### チェック項目
- [ ] メモリ使用量が10MB未満
- [ ] unlockが2秒以内(ネットワーク込み)
- [ ] 署名が100ms以内(1回あたり)

---

## 結果記録

| 項目 | 結果 | 備考 |
|------|------|------|
| SE鍵生成 | ☐ | Touch ID 不要 |
| ECIES wrap/unwrap | ☐ | Touch ID 1回 |
| vault unlock (Touch ID) | ☐ | Touch ID 1回 |
| SSH署名 (vault鍵) | ☐ | |
| launchd自動起動 | ☐ | |
| KeepAlive復帰 | ☐ | |
| GitHub Verified | ☐ | 1回のみ |
| メモリ < 10MB | ☐ | |
| unlock < 2s | ☐ | |

**全項目✅でリリース可能。**

---

*このチェックリストはリリースごとに実行する。CIで検証済みの項目(90%)はここに含めない。*
