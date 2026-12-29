# mbw

A Bitwarden CLI and SSH agent for Apple Silicon Macs, written in MoonBit. Read and update vault items, get site TOTP codes, and sign Git commits with vault-backed SSH keys. Optional Secure Enclave enrollment lets you unlock the last synced vault offline with Touch ID **or your Mac login password**.

**Pre-alpha.** Tested against isolated Vaultwarden 1.37.5 accounts. Linux is a development and CI target, not a supported desktop installation.

[Install or upgrade](docs/installation.md) · [Security model](SECURITY.md) · [Architecture](docs/architecture.md) · [Release checks](docs/release-checklist.md)

> **Upgrading from the old CryptoTokenKit helper?** Before replacing any binaries, run `mbw touchid disable` with the old CLI, agent and helper. The new helper cannot remove the old identity. Then stop the on-demand agent with `mbw stop-agent` or unload the LaunchAgent with `launchctl bootout` as shown in [migration](docs/installation.md#upgrade-or-remove). Otherwise `KeepAlive` will restart it.

## Build with Nix

From a trusted checkout on an Apple Silicon Mac:

```sh
nix build
./result/bin/mbw version
```

The package includes the CLI, agent and Secure Enclave helper. See [installation and updates](docs/installation.md#nix-package) to keep them together and on your `PATH`.

## First use

After [building and installing the CLI and agent](docs/installation.md), set your server and account. Use a test account while evaluating mbw.

```sh
mbw config set base_url https://vault.example.com
mbw config set email you@example.com
mbw preflight
mbw unlock
mbw status
mbw item list
```

`preflight` checks local configuration and agent availability, not server credentials. `unlock` starts the agent if necessary. On an unenrolled Mac, enter the Bitwarden master password at the hidden terminal prompt. A password unlock signs in and syncs. If your account requires an authenticator, enter the six-digit code at the second hidden prompt. Email codes, WebAuthn and Duo are not supported.

**While unlocked, other processes running as your user can read secrets and sign.** With server authorization they can also change items. `--reveal` and confirmation prompts guard against accidents, not malicious local processes. See [SECURITY.md](SECURITY.md) before enrolling a Mac or running untrusted software.

## Vault items

`item list` and a plain `item get` return metadata only: ID, title, category, folder and username. Use `list` to find an ID; `get`, `edit` and `delete` refuse ambiguous matches. UUID-shaped selectors are IDs only. Other selectors match an exact name or login URI. `-i` ignores case in names. Only `list --title` supports substring search.

```sh
mbw item list --title 'Recovery' --category note
mbw item get 'Example' --fields username
mbw item get 'Example' --fields password --reveal
mbw item get 'Example' --otp
mbw item get 'Recovery instructions' --fields note --reveal
```

`--otp` generates a code for a **site in your vault**, not your Bitwarden account login. It accepts Base32 or SHA1 `otpauth://totp/` entries, and rejects empty secrets, HOTP and unsupported algorithms. Field output goes to stdout; don't send it to logs.

```sh
mbw item create --category login --title 'Example' --username alice --folder Work --uri https://example.org
mbw item create --category note --title 'Recovery instructions' < recovery.md
mbw item edit 'Recovery instructions' --note - < updated.md
mbw item edit 'Example' --note 'Non-sensitive note'
mbw item delete 'Example' --username alice --folder Work
```

- **Create:** repeat `--uri` for logins. A missing folder is created first; that step is not rolled back if item creation fails. Success prints JSON with the new `id`.
- **Edit:** update a login password or note, or a secure note's body. Replaced passwords go into encrypted history. `--username` and `--folder` narrow the selection, even for UUIDs; they never change those fields.
- **Notes:** `--note` requires a value. `--note -` replaces only the note from redirected UTF-8 input (up to 65,536 bytes, preserving trailing newlines). Use it for text starting with `-`. Empty input or `--note ''` clears the field. Explicit `--note TEXT` exposes text in argv and possibly shell history. Use a protected stream or hidden prompt for sensitive input. Creating a secure note reads redirected stdin or prompts without echo.
- **Delete:** moves any item type to the trash, never permanently deletes it. Use the Web Vault to restore it. `--yes` skips confirmation; prefer a UUID in scripts.

Writes require both an unlocked vault and server authorization. If creation returns `"syncPending": true`, **the item was created**. Keep the receipt and run `mbw sync`, not another create. Each HTTP request has a 60-second limit. After an uncertain outcome, sync and inspect the server before retrying. [Write guarantees and limitations](docs/vault-writes.md)

## SSH and Git signing

```sh
export SSH_AUTH_SOCK="$HOME/.config/mbw/agent.sock"
mbw item list --category ssh-key   # stored vault items
ssh-add -l                         # identities offered by this agent
```

Use an existing vault key or create a new one **once**:

```sh
mbw item create --category ssh-key --title 'Git signing'
```

The agent generates Ed25519 keys. The receipt includes `id`, `publicKey` and `fingerprint`. There is no private-key import or export command. The agent also signs with compatible existing RSA keys using SHA-2.

In the Git repository you want to configure, save only the **public** key and verify signing before enabling Git integration:

```sh
mbw item get 'Git signing' --fields public-key > "$HOME/.config/mbw/git-signing.pub"
/usr/bin/ssh-add -T "$HOME/.config/mbw/git-signing.pub"
git config --local gpg.format ssh
git config --local gpg.ssh.program /usr/bin/ssh-keygen
git config --local user.signingkey "$HOME/.config/mbw/git-signing.pub"
git commit -S
```

Keep `SSH_AUTH_SOCK` set in shells that use mbw. For GitHub, add the public key as a **Signing Key** under SSH and GPG keys, and use a verified commit email. Local signature verification and GitHub's Verified badge are separate [checks](docs/release-checklist.md).

## Local unlock and synchronization

```sh
mbw touchid enable    # optional: online registration for this Mac
mbw lock
mbw unlock            # approve the macOS dialog on an interactive terminal
mbw sync              # refresh the snapshot when online
```

| Command | Effect |
|---|---|
| `login` | Authenticate to the server without unlocking the vault. |
| `unlock` | Use invocation-scoped `MBW_PASSWORD` if set, otherwise macOS authentication if enrolled, otherwise a hidden master-password prompt. No fallback on empty input, failure or cancellation. |
| `sync` | Never prompts or unlocks. Unlock first when enrolled. A valid refresh token can restore online access; otherwise run `mbw login`. |
| `status` | Show vault state, server session, last sync and enrollment. |
| `lock` | Stop decryption and signing immediately, keeping the in-memory server login. |
| `stop-agent` | Discard runtime state and release both sockets. A KeepAlive LaunchAgent will restart locked. |
| `touchid disable` | Lock, clear runtime credentials and remove this enrollment. Does not revoke backups or all server sessions. |

After an agent restart the vault starts locked. Local approval restores offline reads, site OTP and SSH signing. It cannot tell you about remote changes until you sync. A successful local unlock alone does not authorize server operations. Anyone who can satisfy macOS user presence for your account can unlock the full snapshot and potentially restore online access. Changing fingerprints does not revoke enrollment.

Noninteractive password unlock requires `MBW_PASSWORD` for that invocation. Never put a master password in command arguments, configuration or a LaunchAgent. Account TOTP challenges require a terminal; don't pass codes through stdin, environment variables or flags.

## Development

From the repository root with Nix installed:

```sh
nix develop -c moon update
nix develop -c moon test --deny-warn
nix develop -c bash -c 'umask 022; moon test --target native --deny-warn'
nix develop -c bash -c 'umask 077; moon test --target native --deny-warn'
```

[AGENTS.md](AGENTS.md) is the specification of record. See the [architecture and test map](docs/architecture.md) for package boundaries and verification entry points. Licensed under [Apache-2.0](LICENSE).
