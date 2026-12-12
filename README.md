# mbw

Bitwarden headless SSH agent written in MoonBit.

- Encrypted vault reads and three online mutations: `item create`, `item edit`, and `item delete` (trash)
- ssh-agent socket for **git commit signing** (Ed25519 / RSA-SHA2)
- Opt-in Secure Enclave unlock of the cached vault, SSH keys, and resumable server session
- Key × operation policy and in-memory audit events on signing and secret reads
- Minimal runtime: MoonBit core, mooncrypt, moonseed and a small C socket shim

Target platform: **macOS** (darwin). Development and unit tests run on Linux;
darwin-specific parts (Secure Enclave helper, final dogfooding) are verified on a Mac.

Status: pre-alpha. See [AGENTS.md](AGENTS.md) — the spec of record — and
[docs/moonbit-plan.md](docs/moonbit-plan.md) for the full plan.

**Security note:** sockets are `0600` in a private `0700` directory. mbw verifies the peer UID on the connected socket. This does not distinguish apps running under the same UID; the default policy allows those clients to sign, read available secrets, and, during a full online vault session, modify items. A CLI confirmation is not a security boundary against another process running as you.

## Use

```sh
mbw config set base_url https://vault.example.com
mbw config set email you@example.com
mbw unlock
```

If you created `~/.config/mbw` manually, make it private with `chmod 700 ~/.config/mbw` before starting the agent.

`mbw unlock` uses `MBW_PASSWORD` if set. Otherwise, on an interactive terminal it requests macOS authentication if enrolled (Touch ID or the Mac login password), or prompts without echo for the Bitwarden master password if not. A failed or cancelled authentication does not fall back. For automation, supply `MBW_PASSWORD` only to the intended invocation; it is not inherited by the agent.

`mbw login` authenticates to the server without unlocking. `mbw sync` never prompts or unlocks the agent. With a protected enrollment, unlock first so the refreshed vault can be saved under the enrollment key. `mbw lock` stops signing and decryption without discarding the in-memory server login; `mbw stop-agent` discards both. `mbw status` shows both states and the most recent sync.

`mbw touchid enable` opts this Mac into local vault access and session restoration. After an agent restart, the vault starts locked. Run `mbw unlock` without `MBW_PASSWORD` on a terminal. macOS asks for Touch ID or your **Mac login password**; mbw does not see that password. You can then read the last synced vault, generate item TOTP codes and sign via SSH, even offline. `mbw sync` and writes require the server; a valid refresh token can restore the session without another password or authenticator prompt. If reauthentication is required, run `mbw login`. Offline reads cannot see deletions or revoked sharing rights until sync. Anyone able to satisfy macOS user presence can unlock these capabilities; changing fingerprints does not revoke enrollment.

`mbw touchid disable` locks the vault, forgets the local enrollment and clears the daemon's session credentials. It does not revoke sessions on the server or erase other copies of the enrollment (including backups). Re-enabling requires online registration. **Upgrading from the old CTK helper:** first run `mbw touchid disable` with the old CLI, agent and helper, then `mbw stop-agent`; install the new binaries together and enroll again. Do not manually remove the old file in lieu of removing the CTK identity.

### Account two-step login

If the server asks for an authenticator code during `mbw login`, a password-based `mbw unlock`, or `mbw touchid enable`, enter the six digits from your authenticator at the hidden terminal prompt. Do not pass codes in arguments, environment variables, or stdin. If no terminal is available, a challenged login fails; run `mbw login` interactively first. `mbw item get … --otp` is unrelated: it generates a code for a site stored *inside* an unlocked vault. It accepts a Base32 secret or a SHA1 `otpauth://totp/` URI. Unsupported algorithms and HOTP entries return an error rather than an incorrect code.

Without enrollment, credentials only live in agent memory. With enrollment, the refresh token and server-issued remembered-device token may be saved **encrypted** under the local enrollment key. The refresh token renews a server session; the remembered-device token can waive the second step on a fresh password grant if the server accepts it. Neither the access token nor your master password is saved. Server policy, expiry or revocation may require another code. `sync` never prompts, and local macOS unlock does not require a network connection. Email codes and WebAuthn/Duo are not supported.

### Vault items

`mbw item list` shows non-secret metadata (ID, title, category, folder and username). Filter with `--title`, `--category`, `--folder` or `--username`. Use an ID from this list to select a specific item. `item get`, `edit` and `delete` do not pick a winner among ambiguous titles.

```sh
mbw item list --title 'Recovery' --category note
mbw item get "$id"
mbw item get "$id" --fields note --reveal
mbw item get 'Example' --fields username
mbw item get 'Example' --otp
mbw item get 'Git signing' --fields public-key
```

Use `mbw item list --category ssh-key` for stored vault items. `ssh-add -l` lists the identities advertised by the agent selected via `SSH_AUTH_SOCK`; to target mbw explicitly with its default socket, run `SSH_AUTH_SOCK="$HOME/.config/mbw/agent.sock" ssh-add -l`. To change only the SSH socket, stop the agent and run `mbw config set socket_path "$HOME/.config/mbw/signing.sock"`. Set `SSH_AUTH_SOCK` to the same absolute path. An explicit `mbw-agent --ssh-socket` takes precedence; `mbw config unset socket_path` restores the default. Listing is not proof of signing permission: use `ssh-add -T public-key.pub` on the same socket to verify signing. There is no private-key field output.

```sh
mbw item create --category login --title 'Example' --username alice --folder Work --uri https://example.org
mbw item create --category note --title 'Recovery instructions' < recovery.md
mbw item edit 'Recovery instructions' --note - < updated.md
mbw item edit 'Example' --note 'Non-sensitive note'
mbw item create --category ssh-key --title 'Git signing'
mbw item delete 'Example' --username alice --folder Work
```

`item create` prints JSON containing the server's `id`. For `ssh-key`, it also includes `publicKey` (the OpenSSH line to register on GitHub) and `fingerprint` (SHA256). On edit/delete, `--username` and `--folder` only narrow the selection; they do not change fields.

When creating a secure note, redirected stdin supplies the body. When editing a login or secure note, `--note -` reads redirected UTF-8 through EOF (up to 65,536 bytes), including blank lines and trailing newlines. An empty body clears the field. The value after `--note` is required; use stdin for literal text starting with `-`. `--note 'text'` puts the text in process arguments and possibly shell history: for sensitive notes, use redirection or the hidden interactive prompt. Passwords and SSH private keys cannot be supplied as arguments. `ssh-key` generates a new Ed25519 key in the agent and saves it encrypted in the vault; it does not read an existing private key or print the new one. During `edit` you can keep, clear or replace each editable field; other fields are preserved. For login items, replacing a password retains its previous encrypted value in password history. A UUID-shaped selector matches only an ID, never a title; any explicit username/folder filter must also match. Other selectors match by name or login URI; `-i` ignores case when matching names. `item delete` moves an item to the server's trash, never permanently deletes it. `--yes` skips the confirmation; use an item UUID in scripts. A missing folder named by `item create` is created; a successful folder creation is not rolled back if the item creation fails.

Writes require both a full vault unlock and a live server login. A local unlock alone does not authorize a write on the server. If creation is acknowledged but the local sync fails, the command still returns its creation receipt with `"syncPending": true`: run `mbw sync`, not `item create` again. Each HTTP request has a 60-second timeout. If a request times out or its outcome is otherwise uncertain, sync and inspect the vault before retrying; an interrupted request may already have changed the server. Use the Web Vault to restore a trashed item.

## Build

```sh
nix develop -c moon test          # unit tests
nix develop -c moon build cmd/mbw cmd/mbw-agent --target native
```

See [the macOS checklist](docs/release-checklist.md) for HTTPS, launchd, Secure Enclave and GitHub signing tests.
