# mbw-se-helper (macOS)

This Swift command holds the P-256 private key in the Secure Enclave through the macOS Data Protection Keychain. Private-key use requires the current Touch ID enrollment. The helper does not persist the vault user key or its ciphertext.

## Build and sign

```sh
swiftc -warnings-as-errors -O -o mbw-se-helper cmd/mbw-se-helper/main.swift
```

Build with Swift from the Command Line Tools and distribute its output as built, without a separate signing step. Leave the Apple Silicon linker's automatic signature intact. No full Xcode, Apple developer certificate or provisioning profile is required for the CryptoTokenKit path. In a logged-in user's GUI session, the helper uses `/usr/sbin/sc_auth` to create and delete a scoped Secure Enclave identity. The helper does not write a private key to the Data Protection Keychain itself. Install the trusted binary at `/usr/local/bin/mbw-se-helper` (or `/opt/homebrew/bin/mbw-se-helper`). `MBW_SE_HELPER` is an explicit absolute-path override for development.

The `bio` policy does not revoke the old key when fingerprints change. Anyone able to enroll Touch ID for the Mac account is inside the trust boundary for offline SSH signing. Use `mbw touchid disable` to revoke enrollment explicitly. If migrating an experimental enrollment created by the previous helper, remove it with that helper before upgrading, then run `mbw touchid enable`.

## Pipe protocol

| Command | Stdin | Stdout |
|---|---|---|
| `wrap [scope]` | exactly 64 raw bytes, then EOF | Base64 ECIES ciphertext; creates a fresh CTK key, rejects an occupied scope |
| `unwrap <base64-ciphertext> [scope]` | empty | exactly 64 raw bytes on successful Touch ID |
| `reset [scope]` | empty | empty; explicitly removes the scoped key |

Arguments contain only ciphertext and a non-secret scope; never invoke `unwrap` with stdout connected to a terminal or file. Use `mbw touchid disable` to delete the agent's saved registration and scoped Keychain key. Commands without a scope use the standalone round-trip key. For interactive testing, compile with `-D MBW_SE_TEST` to give test keys a separate label prefix. See [the release checklist](../../docs/release-checklist.md).
