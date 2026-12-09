# mbw-se-helper (macOS)

This Swift command holds the P-256 private key in the Secure Enclave through the macOS Data Protection Keychain. Private-key use requires the current Touch ID enrollment. The helper does not persist the vault user key or its ciphertext.

## Build and sign

```sh
swiftc -warnings-as-errors -O -o mbw-se-helper cmd/mbw-se-helper/main.swift
codesign --force --sign '<Apple signing identity>' --identifier com.mbw.se-helper \
  --options runtime --entitlements cmd/mbw-se-helper/entitlements.plist mbw-se-helper
codesign --verify --strict mbw-se-helper
```

Use a consistent identity and bundle identifier with Keychain access in the logged-in user's GUI session. An ad-hoc signature can verify structurally while Data Protection Keychain access fails with `-34018`; in that case verify the Apple identity and its provisioning/Keychain entitlements. Do not disable Library Validation. Install the trusted binary at `/usr/local/bin/mbw-se-helper` (or `/opt/homebrew/bin/mbw-se-helper`). `MBW_SE_HELPER` is an explicit absolute-path override for development.

## Pipe protocol

| Command | Stdin | Stdout |
|---|---|---|
| `wrap [scope]` | exactly 64 raw bytes, then EOF | Base64 ECIES ciphertext; creates the SE key if missing |
| `unwrap <base64-ciphertext> [scope]` | empty | exactly 64 raw bytes on successful Touch ID |
| `reset [scope]` | empty | empty; explicitly removes the scoped key |

Arguments contain only ciphertext and a non-secret scope; never invoke `unwrap` with stdout connected to a terminal or file. Use `mbw touchid remove` to delete the agent's saved registration and scoped Keychain key. Commands without a scope use the standalone round-trip key. For interactive testing, compile with `-D MBW_SE_TEST` and a distinct signing identifier. See [the release checklist](../../docs/release-checklist.md).
