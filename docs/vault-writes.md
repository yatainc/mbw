# Vault writes: design and verification

The normative scope is in [AGENTS.md §2](../AGENTS.md). The interface is documented in the [README](../README.md#vault-writes).

## Reference behavior

- [rbw 1.15.0 CLI](https://github.com/doy/rbw/blob/1.15.0/src/bin/rbw/main.rs) and [commands](https://github.com/doy/rbw/blob/1.15.0/src/bin/rbw/commands.rs): `add` creates a login, supports a positional username, repeated URIs (default match mode), and a folder, creating the folder if missing. `edit` updates a login password/notes or a secure note; password history retains the old encrypted password. `edit` and `remove` use the same UUID, URI, or name selector with optional username/folder and case-insensitive string matching. `generate` is a separate command, not part of this change.
- [bw delete](https://github.com/bitwarden/clients/blob/cli-v2025.10.0/apps/cli/src/vault/delete.command.ts) defaults to trash; rbw's DELETE is destructive. Use **only** `PUT /ciphers/{id}/delete`; no permanent-delete mode. An item must resolve unambiguously; terminal confirmation is bound to its ID.
- [bw cipher request](https://github.com/bitwarden/clients/blob/cli-v2025.10.0/libs/common/src/vault/models/request/cipher.request.ts) sends the observed revision. [Vaultwarden 1.37.5](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/ciphers.rs) uses `encryptedFor` (account UUID, not organization UUID) and `lastKnownRevisionDate`. Its update check has a one-second tolerance and its trash endpoint is unconditional. Rechecking ID and revision before sending prevents edits to a changed selection during prompting, **not** all races between independent clients. Folder creation and item creation are two requests, not an atomic transaction.

## Implementation sequence

1. Pin observable behavior with MoonBit tests derived from rbw's selectors/history and bw's wire operations, then exercise the unimplemented commands against an isolated Vaultwarden (Red).
2. Add authenticated HTTP operations under `src/bitwarden/api`. CLI handles argument parsing, hidden terminal input and confirmation. Agent authorizes **online + full vault**, selects from a fresh encrypted sync response, then constructs and sends only the requested mutation. Reuse the existing TLS, key hierarchy, session and post-mutation sync paths (Green).
3. Keep the read-only sync projection out of update request construction: use the original JSON and copy only the containers being modified. Keep/clear/replace input avoids writing plaintext editor files. Use the session revision to discard stale work; don't replay a request whose acknowledgement was lost. Retire a trashed SSH key locally and from its offline signing snapshot before sending the deletion. Selection, payload construction and HTTP transport are separate from orchestration.
4. Simplify using JSON pattern matching, standard collections, authenticated field encryption and UTC formatting. Keep comments describing non-obvious compatibility and ordering constraints, not restatements of the code. Validate through the CLI and independent server reads rather than its success messages.

## Verification

`host/vault_cli_e2e.mbtx` drives the real CLI/agent. The isolated second client reads fresh server JSON, checks decrypted values, untouched ciphertext and history, and checks `deletedDate` after removal. A second editor runs while confirmation is pending to test stale removal. Locked/SSH-only writes must fail, including SSH-only with a token. `--rbw` additionally decrypts the edited login in an isolated rbw 1.15.0 profile. Run TLS/launchd separately from the HTTP rbw oracle, as described in [the release checklist](release-checklist.md).
