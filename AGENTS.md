# AGENTS.md — mbw 仕様の正(spec of record)

このファイルがmbwの唯一の権威ある仕様。設計判断・要求・受け入れ条件はすべてここに記録し、
AIエージェントはここから指示を引用する。詳細調査は `docs/` を参照(入力資料)。

## 1. mbw とは

MoonBit で書く Bitwarden クライアント。**読み取り専用**(prelogin/login/sync/復号)の vault アクセスと
ssh-agent ソケットを提供し、git コミット署名(SSH signing)を供給する。ランタイム依存は最小
(moonbitlang/core + mooncrypt + moonseed + ~40行のC stub + Swift SE ヘルパー)。

- **ターゲット: macOS(darwin)専用**。Linux ビルドは開発・テスト用にこの VM で使うのみ
- 開発: T3 エージェント(Linux VM)で実装・単体テスト、darwin 依存部(SE ヘルパー・Touch ID)と
  最終 dogfooding は Mac で検証
- オラクル: rbw 1.15.0(復号結果の bit-for-bit 比較)、標準ツール(`ssh-add`/`ssh-keygen`/GitHub Verified)

## 2. 確定済みの設計判断(変更にはこの節の編集を要す)

| 決定 | 内容 |
|---|---|
| 読み取り専用 | 書き込み API を持たない。Vaultwarden 1.37+ の 422 問題を構造的に回避 |
| 認証 | API key(client_id/secret、env または config)。2FA は TOTP(env)のみ |
| unlock | env / file / stdin の 3 経路 + **Touch ID(macOS、主経路)**。pinentry プロトコルは実装しない |
| Touch ID | セッションスコープ Secure Enclave ラップ(rbw PR #374 準拠)。master password はキャッシュしない。SE 鍵・ラップ済み鍵は揮発。再起動後の初回は必ず master password |
| peer 識別 | **持たない**(macOS に SO_PEERCRED なし)。ポリシーは 鍵×操作、監査の peer は `unknown` |
| 設定 | JSON 1 ファム(src/config)。TOML は使わない |
| クライアントバージョン | sync リクエストは新しめのバージョンを広告(Vaultwarden の SSH 鍵 gating 回避) |
| 秘密の扱い | private_key は署名のみに使用。CLI/MCP の出力パスを作らない。argv・ログに出さない。復号済み鍵はメモリのみ |

## 3. 開発コマンド(この VM)

```sh
nix develop ~/mbw -c bash        # ツールチェーン入りシェル(moonbit-overlay + tcc ラップ)
cd ~/mbw
moon check                       # 構文・型(警告ゼロを保つ)
moon test                        # 単体テスト(既定 wasm バックエンド)
moon test --target native        # native(小 C stub / tcc 経由)
moon build cmd/mbw --target native
moon fmt                         # 提出前
moon add <pkg>                   # 依存追加(mooncakes)
```

- テスト原則: **自己申告ではなく観測に assert**。verify loop(`host/*.sh` / `.mjs`)は実バイナリの
  入出力トランスクリプトを比較する。rbw がオラクルとなる場面は bit-for-bit で比較する
- quickcheck はコーデック往復などに使う(`moonbitlang/core/quickcheck`)
- 依存の追加・バージョン変更は AGENTS.md この節に記録する

## 4. マイルストーンと受け入れ条件

### M0 暗号スパイク
| T | 内容 | 受け入れ条件 |
|---|---|---|
| T1 | KDF(Argon2id/PBKDF2、prelogin→master key/auth hash) | RFC 9106/8018 ベクタ + vault fixture を rbw と bit-for-bit 一致 |
| T2 | EncString(type 0/2 AES-CBC+HMAC、鍵階層) | fixture 復号が rbw と一致 |
| T3 | HTTP 層(core/async/http) | 録音 Vaultwarden 応答の transcript assert |

### M1 ログイン〜鍵取得
| T | 内容 | 受け入れ条件 |
|---|---|---|
| T4 | identity token(API key + TOTP) | 実 Vaultwarden で token 取得 |
| T5 | sync + SSH 鍵アイテム復号 | `mbw get sshkey <name> --raw` ≡ `rbw get --field=private_key` |
| T6 | バージョン広告 | Vaultwarden の SSH 鍵 gating を通過 |

### M2 ssh-agent
| T | 内容 | 受け入れ条件 |
|---|---|---|
| T7 | UDS(C stub)+ raw_fd ストリーム | listen/accept トランスクリプト byte 比較 |
| T8 | エージェントプロトコル(list/sign) | `ssh-add -l` / `ssh-add -T` が通る |
| T9 | 署名(Ed25519/RSA-SHA2) | `ssh-keygen -Y sign` → GitHub Verified、`ssh -T git@github.com` 成功 |
| T10 | 監査ログ | 全要求を記録(peer: unknown) |

### M3 daemon UX + Touch ID + 導入(Mac)
| T | 内容 | 受け入れ条件 |
|---|---|---|
| T11 | control socket(unlock/refresh/lock/status) | 動作 |
| T12 | lock_timeout + ポリシー + approve | ポリシー外は保留→`approve <id>` で解決、監査記録 |
| T13 | nix darwin ビルド | flake + TLS(libssl)の darwin 検証 |
| T14 | Swift SE ヘルパー | 実 Mac で SE 鍵生成・ECDH 動作 |
| T15 | ECIES ラップ | wrap/unwrap 往復の決定的単体テスト(VM 可) |
| T16 | Touch ID 統合 | lock 失効→指紋で再 unlock、再起動後は master password |
| T17 | dogfooding | Mac の git 署名が mbw + Verified、日常 unlock が指紋完結 |

### M4(MVP 後)
MCP インターフェース(アクションのみ・value-blind)/ `run --item`(プロセス境界注入)

## 5. セキュリティ不変条件(全コミットで守る)

1. 秘密(パスワード・private key・token)を argv・ログ・エラーメッセージに出さない
2. private_key の出力 API を作らない(署名専用)
3. 復号済み秘密鍵はディスクに書かない(メモリのみ、メモリ上のラップを除く)
4. 鍵ファイル・ソケット・監査ログは 0600
5. パスワード受渡し経路は env/file/stdin/Touch ID のみ。テストでも実秘密を使わない(fixture は専用テスト vault で作成)

## 6. モジュールマップ

```
src/kdf          prelogin → master key / auth hash
src/encstring    EncString 0/2(AES-CBC+HMAC)・1/4(RSA-OAEP)・6(鍵ラップ)
src/api          identity token / prelogin / sync / device register
src/vault        vault モデル・鍵階層・SSH 鍵アイテム
src/wire         RFC 4251 コーデック(read 済み。エンコーダは M2)
src/agent        ssh-agent プロトコル + 署名
src/uds          C stub + RawFdStream(SO_PEERCRED なし)
src/daemon       常駐・lock_timeout・control socket
src/biometry     Touch ID(SE ヘルパー駆動、ECIES は mooncrypt)
src/policy       承認ポリシー(鍵×操作)・承認キュー
src/audit        append-only 監査ログ
src/config       JSON 設定・パスワード経路
cmd/mbw          CLI
cmd/mbw-agent    デーモン(--no-daemonize / launchd)
cmd/mbw-se-helper Swift SE ヘルパー(darwin ビルドのみ)
```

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
- 2026-11-28: **M0 T1 完了**。`src/kdf` — master_key(PBKDF2/Argon2id)・auth_hash・HKDF enc/mac 分割。
  14 テスト緑(wasm+native)。オラクル: RFC ベクタ(PBKDF2 c=1、RFC 9106 Argon2id — mooncrypt 同梙のピン値)、
  Python stdlib 合成フィクスチャ(host/gen_kdf_fixture.py)、MiB→KiB 変換単体。
  依存追加: moonbitstack/mooncrypt@0.5.2, moonbitstack/moonseed@0.2.1。
  次は M0 T2: EncString(type 0/2)の復号 — rbw src/cipherstring.rs が仕様。
  実 vault fixture(ユーザーのテストアカウント)は T2 で準備する必要あり。
