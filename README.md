# mbw

Bitwarden headless SSH agent written in MoonBit.

- **Read-only** vault access (prelogin / login / sync / decrypt) — no write APIs
- ssh-agent socket for **git commit signing** (Ed25519 / RSA-SHA2)
- **Touch ID unlock** on macOS (session-scoped Secure Enclave wrap, rbw PR #374 model)
- Deterministic approval policy (key × operation) with an append-only audit log
- Minimal runtime: moonbitlang/core + mooncrypt + moonseed + a ~40-line C stub

Target platform: **macOS** (darwin). Development and unit tests run on Linux;
darwin-specific parts (Secure Enclave helper, final dogfooding) are verified on a Mac.

Status: pre-alpha (M0). See [AGENTS.md](AGENTS.md) — the spec of record — and
[docs/moonbit-plan.md](docs/moonbit-plan.md) for the full plan.

## Build

```sh
nix develop -c moon test          # unit tests
nix develop -c moon build cmd/mbw --target native
```
