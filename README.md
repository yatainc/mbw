# mbw

Bitwarden headless SSH agent written in MoonBit.

- **Read-only** vault access (prelogin / login / sync / decrypt) — no write APIs
- ssh-agent socket for **git commit signing** (Ed25519 / RSA-SHA2)
- Opt-in, session-scoped Secure Enclave unlock on macOS (hardware verification pending)
- Key × operation policy and in-memory audit events on signing and secret reads
- Minimal runtime: MoonBit core, mooncrypt, moonseed and a small C socket shim

Target platform: **macOS** (darwin). Development and unit tests run on Linux;
darwin-specific parts (Secure Enclave helper, final dogfooding) are verified on a Mac.

Status: pre-alpha. See [AGENTS.md](AGENTS.md) — the spec of record — and
[docs/moonbit-plan.md](docs/moonbit-plan.md) for the full plan.

**Security note**: both sockets are 0600; default policy allows signing and secret reads for processes that can connect. The daemon does not identify the peer.

Password unlock (`MBW_PASSWORD`) works without a helper. With a signed helper, `mbw unlock --enroll-touchid` enables `mbw unlock --touchid` after locking in the same daemon process; it uses the last encrypted snapshot offline. A new password login is required for online sync or after daemon restart.

## Build

```sh
nix develop -c moon test          # unit tests
nix develop -c moon build cmd/mbw cmd/mbw-agent --target native
```

See [the macOS checklist](docs/release-checklist.md) for HTTPS, launchd, Secure Enclave and GitHub signing tests.
