# mbw-se-helper (macOS)

This stateless helper wraps the 64-byte random enrollment key protecting the local vault and resumable server credentials. Each `wrap` creates a fresh CryptoKit Secure Enclave P-256 key-agreement key with `.privateKeyUsage` and `.userPresence`. **Touch ID or the Mac account password** can authorize private-key use; this is not a biometric-only or current-fingerprint-set policy. There is no `sc_auth` call, named identity, helper-managed Keychain item, or helper file.

**Before upgrading a CTK enrollment, run `mbw touchid disable` with the old agent and helper still installed.** Stop the old agent, upgrade, and run `mbw touchid enable` to enroll again. The new daemon rejects v1; the new helper cannot remove the old CTK registration.

## Build

```sh
env -u DEVELOPER_DIR -u SDKROOT /usr/bin/swiftc -warnings-as-errors -O -o mbw-se-helper cmd/mbw-se-helper/main.swift
```

Use the Command Line Tools and leave the linker's automatic signature intact. Install the trusted binary at `/usr/local/bin/mbw-se-helper` or `/opt/homebrew/bin/mbw-se-helper`; `MBW_SE_HELPER` takes an absolute path for development.

## Pipe protocol

| Command | Stdin | Stdout on success |
|---|---|---|
| `wrap [scope]` | pipe: exactly 64 bytes, then EOF | Base64 envelope plus newline |
| `unwrap <base64-envelope> [scope]` | unused | pipe: exactly 64 raw bytes |
| `reset [scope]` | unused | empty (no-op) |

A supplied scope must be 64 lowercase hex digits. Omitting it selects a distinct unscoped envelope. Wrap uses an ephemeral software P-256 key for ECDH with the enclave public key, then HKDF-SHA256 and AES-256-GCM. The versioned envelope includes the enclave key's opaque `dataRepresentation` (not its private scalar), ephemeral public key, scope, nonce, ciphertext and tag. The caller's scope is checked before authentication and bound as AES-GCM associated data. Unwrap performs ECDH inside the enclave using a fresh authentication context. Failures emit no plaintext. Never display, log, or redirect the unwrap pipe to a file.

Disable removes the daemon's enrollment file, not a persistent enclave identity. **A saved copy of the envelope is not revoked**: it may still be usable on the same Mac with user presence. Protect backups accordingly.

## Verification

Run the parser and pipe checks without creating a key or opening an authentication dialog:

```sh
moon run --target native host/se_helper_roundtrip.mbtx -- ./mbw-se-helper --noninteractive
```

For the manual test on a Secure Enclave Mac, omit `--noninteractive`. The harness holds a random fixture in memory, checks that missing and mismatched scopes fail without prompting, then asks you to **cancel**, **use Touch ID**, and **use the Mac account password** in separate dialogs. Enter the password only in the macOS dialog. The harness checks exact bytes, not which authentication method macOS used; confirm the method yourself. Cancel if the requested option is unavailable rather than substituting another method.

To test an upgrade, wrap with build A and perform all unwraps with a different build B of the same protocol (e.g. separately built release and debug binaries). Use the same Mac and user:

```sh
moon run --target native host/se_helper_roundtrip.mbtx -- /absolute/build-A/mbw-se-helper \
  --unwrap-helper /absolute/build-B/mbw-se-helper
```
