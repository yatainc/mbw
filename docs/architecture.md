# mbw architecture

The [specification](../AGENTS.md) is authoritative. See [SECURITY.md](../SECURITY.md) for the trust model. [Archived proposals](archive/) describe earlier designs, not supported commands.

## Processes

```text
mbw CLI ── control.sock ──┐
                          ├── mbw-agent ── HTTPS ── Bitwarden / Vaultwarden
OpenSSH ── agent.sock ────┘       │
                                  ├── encrypted v2 enrollment file
                                  └── pipes ── mbw-se-helper ── Secure Enclave
```

`cmd/mbw` handles terminal input, selectors, disclosure flags and confirmation. It can start the agent on demand. `cmd/mbw-agent` owns both listeners, dispatches requests and checks timeouts. A LaunchAgent can supervise the same program without socket activation. The Swift helper is short-lived and stateless; it wraps and unwraps the enrollment key, **not** individual SSH signatures.

The local protocols are distinct. Control frames use a decimal byte count, newline and exactly that many UTF-8 bytes. SSH frames use a four-byte big-endian length and binary agent messages. Both endpoints verify the connected UID. The agent closes both listeners before acknowledging `STOP`.

## Packages

| Path | Responsibility |
|---|---|
| `src/crypto/{kdf,encstring}` | Bitwarden key derivation and encrypted field codecs. |
| `src/bitwarden/{api,vault}` | HTTP requests, login challenges, refresh, sync, cipher updates and the user → organization → item key hierarchy. |
| `src/ssh/{wire,msg,keys,uds}` | SSH framing, agent messages, Ed25519 generation, signing, OpenSSH key formats and native socket handling. |
| `src/runtime/config` | Shared JSON parsing, validation and path defaults. No password source. |
| `src/runtime/daemon` | Session state, control and signing dispatch, offline cache, item reads, site TOTP and writes. |
| `src/runtime/biometry` | Dispatch to the [Swift helper](../cmd/mbw-se-helper/README.md). |
| `src/runtime/policy` | Key/operation rules and bounded in-memory audit events. A request without a matching rule is refused. |

The runtime joins the Bitwarden and SSH layers. Neither imports the other. Native code is limited to terminal input, Unix socket handling and enrollment storage. Test programs in `host/` may use local packages; shipping code never imports `host/`.

## Session transitions

1. `state.mbt` tracks the optional active vault separately from server credentials. Startup loads only the protected registration and starts locked. `login` authorizes online operations without activating a vault.
2. A password unlock derives keys, authenticates and syncs. An enrolled, interactive local unlock instead uses macOS user presence to recover the protected snapshot. Both produce a full vault session and newly sealed signing keys. Account TOTP belongs to the password grant; site OTP uses a decrypted vault item.
3. `control.mbt` serializes operations that alter auth, enrollment or server state. `LOCK` and `STOP` do not wait for HTTP or user presence. Session identity and revision checks prevent late responses from reactivating a locked vault. Lock retains the server login; stop and unenrollment clear it.
4. `online_snapshot.mbt` and `control.mbt` handle server reads and credential renewal. A rotated refresh token must be saved for an enrolled session before use. A rejected grant does not delete the offline snapshot. A detected change of the protected vault key instead invalidates the old enrollment.
5. `touchid.mbt` binds the v2 enrollment to the account, server, device identifier and control path. `storage_native.c` checks owner, type, permissions and link count, stages updates and syncs publication. `storage_stub.mbt` does not provide persistent enrollment on unsupported backends.
6. `item_read.mbt` returns metadata by default. Writes reselect the target against a fresh server response and check the confirmed identity and revision before submission. See [write behavior and limits](vault-writes.md).

## Nix distribution

`flake.nix` pins the eight Mooncakes archives by version and SHA-256 and builds a temporary `moon.work` from them. A build-time `moon work sync` must leave the project and vendored manifests unchanged. This rejects version mismatches that workspace resolution would otherwise only warn about. `moon build --frozen` needs neither the user's registry nor `.mooncakes/`. The development shell remains separate. Update the archive pins when changing dependencies.

On Darwin the build order is Swift helper → agent → CLI. The package patches the **default** companion paths to immutable Nix store paths, not a `PATH` lookup. Explicit developer overrides still take precedence. Symlinks retain the referenced store outputs for garbage collection. The Swift output skips fixups to preserve the linker's signature. Only the MoonBit executables omit the build-dependent Mach-O UUID. Linux builds no helper and adds the OpenSSL library directory to the agent's runtime search path.

## Verification map

Run `nix develop -c moon run --target native host/NAME.mbtx` from the root. For Vaultwarden, use the exact [release commands](release-checklist.md) and an isolated test account.

| Entry point | What it checks |
|---|---|
| `gen_kdf_fixture`, `gen_encstring_fixture` | Compare OpenSSL output with the named `FIXTURE_*` constants used by the MoonBit unit tests. Missing or changed declarations fail the check. |
| `smoke`, `cmd/mbw/item_cli.t` | Real CLI and agent output, socket selection, restart and input validation. `smoke --bin-dir result/bin` also checks packaged auto-start with an isolated HOME and no path overrides. The latter uses `moon cram test`. |
| `protocol_check` | Static source checks for framing and search paths, not a substitute for socket tests. |
| `sign_verify` | Apple OpenSSH on macOS or system OpenSSH on Linux verifies both signing algorithms and rejects altered messages. |
| `vault_cli_e2e` | Real server, CLI, agent, SSH and Git. Optional rbw comparison, account TOTP, TLS, launchd and simulated or real local unlock. |
| `validate_plist`, `se_helper_roundtrip` | LaunchAgent template and helper protocol. Only interactive operation tests real user presence. |

`host/sign_verify/` and `host/rbw_oracle/` import repository code that standalone `.mbtx` files cannot import directly. `rbw_pinentry.mbtx` and `se_helper_fixture.mbtx` are disposable fixtures, never installation targets.
