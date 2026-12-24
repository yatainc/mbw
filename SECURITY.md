# Security model

mbw is pre-alpha. Use a test vault while evaluating it. [AGENTS.md §2 and §5](AGENTS.md) define the product requirements. This document describes what those controls do and where they stop.

## What an unlocked agent authorizes

- The SSH and control sockets are `0600` inside a private `0700` directory. mbw checks ownership, socket paths and the connected peer's UID. It does not identify the calling application.
- **Any process running as your user can use the default policy.** While unlocked it can request signatures, read available secrets and generate site OTPs. With server authorization it can also change vault items. `--reveal` and confirmations are accident prevention, not access control. Hiding `SSH_AUTH_SOCK` is not isolation. Run untrusted jobs as a separate user or in an environment without access to your files and sockets.
- SSH private keys are not offered for export. The agent seals signing material in memory with a per-unlock key and discards that key on lock. There is no per-signature authentication, hardware enforcement of each SSH signature, guaranteed memory erasure, `mlock` or protection against a compromised agent.
- `mbw lock` stops local decryption and signing. It does not log out, revoke credentials, cancel an already submitted change or erase copies of past output. The timer runs from unlock. Do not assume sleep or screen lock triggers `mbw lock`.
- Audit events are in memory only. They are not an enduring record or a way to attribute actions to individual same-user applications.

## Credentials and local enrollment

| Material | Handling |
|---|---|
| Bitwarden master password | Hidden terminal input or invocation-scoped `MBW_PASSWORD`; never persisted by mbw or inherited by the auto-started agent. |
| Account authenticator code | Hidden terminal prompt only, on a supported challenge. Not the same as a stored site's OTP. |
| Access token | Memory only. |
| Refresh and remembered-device tokens | Memory only unless you explicitly enroll this Mac. The refresh token can restore server authorization. The device token may waive a challenge on a later password login if accepted by the server. |
| Mac login password | Entered into macOS, never into mbw. |

`mbw touchid enable` creates a v2 enrollment, normally `~/.config/mbw/control.sock.touchid`. This is a **file**, not a Keychain entry storing tokens. It contains a wrapped random 64-byte enrollment key and an authenticated encrypted payload covering the last synced vault, vault user key and resumable credentials. The original protected `profile.key` is replaced by a digest marker. The file size, format version, synchronization time, binding digests and wrapped-key metadata are not secret.

The [Swift helper](cmd/mbw-se-helper/README.md) uses a device-bound Secure Enclave P-256 key, ECDH, HKDF-SHA256 and AES-GCM. Its opaque key representation is not a portable private key. **Touch ID or the Mac account password** authorizes the same operation. Anyone able to satisfy that check can unlock the entire cached vault and potentially regain online access. Changes to the fingerprint set do not automatically revoke enrollment. Only trust binaries and helper paths you control: a malicious helper can access plaintext after approval.

A file copy alone is not expected to unlock on a different Mac. A copy restored on the enrolled Mac at the matching path may still work after user approval, **even after `touchid disable`**. The stateless helper cannot invalidate backups. Protect this file and backups as sensitive data.

## Online and offline limits

Offline reads and signing use the last saved snapshot. Remote deletion, sharing changes and session revocation cannot erase that snapshot. Revoked server credentials prevent online actions once detected, not local access. Run `mbw sync` to update the vault. A private CA is opt-in via `MBW_CA_FILE`; never disable certificate or hostname verification.

Avoid secrets in argv, shell history, CI logs and redirected output. Explicit `item edit --note TEXT` exposes the note to process listings and possibly history; use the hidden prompt or `--note -` with protected input instead. Treat a lost write reply as uncertain; see [write semantics](docs/vault-writes.md).

## Suspected compromise or disclosure

1. Lock the agent, then disable enrollment if you still control the Mac. Stop the agent or unload its LaunchAgent. Disabling removes the current file and clears runtime credentials, not remote sessions.
2. From a trusted device, revoke affected server sessions. If the Mac, an unlocked agent or any plaintext could have been accessed, rotate affected credentials and SSH keys. Re-enroll only after the environment is trusted.
3. Report security issues privately to the repository owner. Use GitHub's private vulnerability reporting if enabled. Do not open a public issue containing sensitive details. Include the version, OS, impact and a minimal reproduction using disposable data only. Never attach a real vault, enrollment file, key, token or unredacted terminal transcript.
