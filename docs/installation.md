# Install mbw on an Apple Silicon Mac

mbw is pre-alpha. Use a dedicated test account and a trusted checkout. Use Nix with flakes, Git and Apple OpenSSH. The Nix package includes a helper built with Nix's Swift compiler. The manual build below uses Apple's Command Line Tools. Neither needs full Xcode, a Developer ID or a provisioning profile.

**Already enrolled with an old version?** Read [upgrade or remove](#upgrade-or-remove) before replacing anything.

## Nix package

From the repository root, `nix build` creates `result/bin/{mbw,mbw-agent,mbw-se-helper}`. Try `./result/bin/mbw version` or `nix run . -- version`. There is no preliminary `moon update`. The first build downloads the pinned toolchains and dependencies. Keep Nix installed: these binaries refer to companion executables in the Nix store and are not a portable bundle.

To install without changing `/usr/local/bin` or your default Nix profile, choose a dedicated output link:

```sh
mkdir -p "$HOME/.local/opt"
nix build --out-link "$HOME/.local/opt/mbw"
export PATH="$HOME/.local/opt/mbw/bin:$PATH"
mbw version
```

Keep the link to prevent garbage collection and add the `PATH` change to your shell startup file. Unset `MBW_AGENT` and `MBW_SE_HELPER` if previously set. The CLI starts its own packaged agent, which uses the matching helper. Stop any earlier agent first: an existing control socket takes precedence. For launchd, replace `/usr/local/bin/mbw-agent` in a **copy** of the template with the absolute path to the agent through this link; do not use `$HOME` literally or a version-specific store path. See [first use](../README.md#first-use).

To update, follow [upgrade or remove](#upgrade-or-remove), build from the new trusted checkout with the same `--out-link`, then restart the agent. To uninstall after unenrolling and stopping, remove the output link and your PATH change, not the store directory.

## Manual build from source

From the repository root:

```sh
nix develop -c moon update
nix develop -c moon build --release --target native cmd/mbw cmd/mbw-agent
env -u DEVELOPER_DIR -u SDKROOT /usr/bin/swiftc -warnings-as-errors -O -o mbw-se-helper cmd/mbw-se-helper/main.swift
```

The Swift helper is optional for password-only use. Do not manually re-sign it. The linker supplies the native signature. Building locally is not a test of Gatekeeper behavior for downloaded binaries.

For a terminal-only trial without installing, set these paths in the current shell **before** starting an agent:

```sh
build="$PWD/_build/native/release/build/cmd"
export MBW_AGENT="$build/mbw-agent/mbw-agent.exe"
export MBW_SE_HELPER="$PWD/mbw-se-helper"
mbw() { "$build/mbw/mbw.exe" "$@"; }
mbw version
```

This still uses your normal configuration directory. If you have an existing setup, use the [isolated test harness](release-checklist.md) instead. Do not point these environment variables at untrusted executables.

## Install manually built binaries

For persistent use, install into a trusted directory. The following assumes you have permission to install in `/usr/local/bin`. Do not run the agent as root. Use a fresh shell if you set the trial overrides.

```sh
build="$PWD/_build/native/release/build/cmd"
install -m 755 "$build/mbw/mbw.exe" /usr/local/bin/mbw
install -m 755 "$build/mbw-agent/mbw-agent.exe" /usr/local/bin/mbw-agent
# Optional for local unlock:
install -m 755 mbw-se-helper /usr/local/bin/mbw-se-helper
```

The manually built CLI starts `/usr/local/bin/mbw-agent` on demand for login or unlock. The agent looks for the helper in `/usr/local/bin` and `/opt/homebrew/bin`. `MBW_AGENT` and `MBW_SE_HELPER` are absolute-path overrides, not signature checks. See [first use](../README.md#first-use) to configure your account.

## Configuration

`mbw config show` displays effective settings. For an on-demand agent, run `mbw stop-agent` before changes. For a LaunchAgent, use `bootout` first. Restore a default with `mbw config unset NAME`.

| Setting | Default | Meaning |
|---|---|---|
| `base_url` | required | Server root, e.g. `https://vault.example.com`. HTTP is limited to loopback. |
| `email` | required | Account email, trimmed and nonempty. |
| `lock_timeout` | `3600` | Seconds from unlock, not an idle timer. `0` disables the timeout. |
| `accept_interval_ms` | `20` | Listener poll interval, at least 1 ms. |
| `socket_path` | `~/.config/mbw/agent.sock` | Absolute SSH socket path. An explicit agent `--ssh-socket` takes precedence. |

The settings file is `~/.config/mbw/config.json`. The CLI creates the directory when saving. If you created it manually, it must be owned by you, mode `0700`, with no unsafe ACL. The default control socket is `~/.config/mbw/control.sock`. Changing `socket_path` does **not** move that socket or the enrollment file. Set `SSH_AUTH_SOCK` to your selected SSH socket in each client environment.

For a custom SSH socket, stop the agent first and create a dedicated directory you own. The agent does not create it and rejects shared directories, unsafe ACLs and symlinks. For example:

```sh
mkdir -m 700 "$HOME/.config/mbw-ssh"
mbw config set socket_path "$HOME/.config/mbw-ssh/agent.sock"
export SSH_AUTH_SOCK="$HOME/.config/mbw-ssh/agent.sock"
```

Restart the LaunchAgent or use `mbw unlock` for on-demand startup.

For a private CA, set `MBW_CA_FILE` to a trusted PEM file in the **agent's** environment before startup. Hostname verification remains enabled. Do not put credentials in the URL, settings or plist.

## Optional LaunchAgent

Use only one startup method per socket. Stop any on-demand agent first. Inspect the [template](../cmd/mbw-se-helper/assets/com.mbw.agent.plist). The commands below assume a manual installation. For Nix, install your edited copy instead. From the repository root, in a logged-in GUI session:

```sh
mkdir -p "$HOME/Library/LaunchAgents"
plist="$HOME/Library/LaunchAgents/com.mbw.agent.plist"
install -m 644 cmd/mbw-se-helper/assets/com.mbw.agent.plist "$plist"
launchctl bootstrap "gui/$(id -u)" "$plist"
mbw status
```

`KeepAlive` restarts a stopped agent in the locked state. The agent creates its own sockets. Do not add launchd `Sockets`, `HOME=~` or `MBW_PASSWORD`. A LaunchAgent does not inherit your interactive shell's environment. For testing without permanent installation, see the [temporary job procedure](release-checklist.md).

## Troubleshooting

| Symptom | First check |
|---|---|
| `agent not running` | Run `mbw preflight`; verify the configured account, binary paths, directory owner and permissions. |
| `ssh-add` sees the wrong keys | Check `SSH_AUTH_SOCK`, then `mbw status` and `/usr/bin/ssh-add -l`. Check the selected public key with `ssh-add -T`. |
| Unlock requests the master password unexpectedly | Check enrollment and whether `MBW_PASSWORD` is set. A failed OS check never falls back automatically. |
| Server session expired | Run `mbw login` on a terminal, then `mbw sync` while unlocked. |
| Registration mismatch | Restore the original server, account and control path. Never overwrite a mismatched registration to bypass the check. |
| A write timed out | Sync and inspect the target before retrying. A missing acknowledgement can hide a successful mutation. |

## Upgrade or remove

1. **For v1 CryptoTokenKit enrollment, before replacing the old binaries**, run `mbw touchid disable` with the old CLI, agent and helper. Deleting the file alone leaves the old CTK identity. For a compatible v2 upgrade you can keep the enrollment. Before uninstalling or switching accounts, disable the enrollment while the matching setup is still available.
2. Stop the on-demand agent with `mbw stop-agent`. For launchd use `launchctl bootout "gui/$(id -u)/com.mbw.agent"` instead. Leave it stopped while replacing binaries or editing settings.
3. For upgrades, replace the CLI, agent and helper together. Restart the LaunchAgent if used, otherwise run `mbw unlock`. After v1 migration, enroll again online with `mbw touchid enable`.
4. For removal, delete only the binaries and plist you installed, and remove any Git signing and `SSH_AUTH_SOCK` settings you added. Keep any public keys needed to verify past signatures. Removing the local registration does not revoke [backups or server sessions](../SECURITY.md).
