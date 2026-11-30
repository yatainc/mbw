# mbw-se-helper — Secure Enclave + Touch ID helper

Standalone Swift CLI. Called by mbw (MoonBit) via subprocess.

## Build (Mac)

```sh
swiftc -O -o mbw-se-helper main.swift
codesign --force --sign "Developer ID Application: <YOUR_NAME> (<TEAM_ID>)" \
  --entitlements entitlements.plist \
  --options runtime,library \
  mbw-se-helper
```

## Protocol

One operation per invocation, base64 on stdin/stdout.

### generate

Creates a new SE key pair (deletes existing). Private key is stored in
Keychain with `kSecAccessControlBiometryCurrentSet` (Touch ID required
for private key use). Outputs the public key as base64.

```
$ mbw-se-helper generate
BDMbEFAAAEj...base64...
```

### wrap `<b64_pubkey>`

Reads base64(plaintext) from stdin, encrypts with the SE public key
using `eciesEncryptionCofactorVariableIVX963SHA256AESGCM`. Outputs
base64(ciphertext). Does NOT require Touch ID (public key operation).

```
$ echo "dXNlcl9rZXlfYnl0ZXM=" | mbw-se-helper wrap BDMbEFAAAEj...
QUJDREVGR0g...base64...
```

### unwrap

Reads base64(ciphertext) from stdin, decrypts with the SE private key
using `eciesEncryptionCofactorVariableX963SHA256AESGCM`. **Triggers
Touch ID** (via `biometryCurrentSet` access control). Outputs
base64(plaintext).

```
$ echo "QUJDREVGR0g..." | mbw-se-helper unwrap
# Touch ID prompt appears
dXNlcl9rZXlfYnl0ZXM=
```

## Security model

| Asset | Location | Protection |
|-------|----------|-----------|
| SE private key | Secure Enclave chip | Hardware (never leaves) |
| Intermediate symmetric key | This process (μs) | Hardened Runtime + SIP |
| Plaintext (user_key) | This process → mbw process | Hardened Runtime + SIP |
| Encrypted blob (on disk) | File 0600 | SE key required to decrypt |

Mitigations applied:
- Hardened Runtime + Library Validation (no library injection)
- Single-purpose binary (minimal TCB)
- `.biometryCurrentSet` (key invalid on biometric re-enrollment)
- Per-use re-derivation (no key caching)
- Plaintext zeroized after print

Known limitation (accepted): the intermediate symmetric key exists
briefly in application process memory. This is a macOS API constraint
(Apple's own PCC uses the same model). Hardened Runtime + SIP protect
this window against root/malware.

## Exit codes

- 0: success
- 1: operation failed (see stderr)
