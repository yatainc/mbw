# Vault writes: design and verification

The normative scope is in [AGENTS.md §2](../AGENTS.md). The public commands are `item create`, `item edit`, and `item delete`; their input is not bw's encoded JSON. `--category ssh-key` generates a fresh Ed25519 key in the agent; only encrypted private material enters the HTTP request. Redirected input supplies a new secure note, or replaces only the note field of an existing note/login with `item edit ID --note -`. An explicit `--note TEXT` is opt-in argv disclosure. See the [README](../README.md#vault-items).

## Reference behavior

- [rbw 1.15.0 CLI](https://github.com/doy/rbw/blob/1.15.0/src/bin/rbw/main.rs) and [commands](https://github.com/doy/rbw/blob/1.15.0/src/bin/rbw/commands.rs): `add` creates a login, supports a positional username, repeated URIs (default match mode), and a folder, creating the folder if missing. `edit` updates a login password/notes or a secure note; password history retains the old encrypted password. `edit` and `remove` use the same UUID, URI, or name selector with optional username/folder and case-insensitive string matching. `generate` is a separate command, not part of this change.
- [bw delete](https://github.com/bitwarden/clients/blob/cli-v2025.10.0/apps/cli/src/vault/delete.command.ts) defaults to trash; rbw's DELETE is destructive. Use **only** `PUT /ciphers/{id}/delete`; no permanent-delete mode. An item must resolve unambiguously; terminal confirmation is bound to its ID.
- [bw cipher request](https://github.com/bitwarden/clients/blob/cli-v2025.10.0/libs/common/src/vault/models/request/cipher.request.ts) sends the observed revision. [Vaultwarden 1.37.5](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/ciphers.rs) uses `encryptedFor` (account UUID, not organization UUID) and `lastKnownRevisionDate`. Its update check has a one-second tolerance and its trash endpoint is unconditional. Rechecking ID and revision before sending prevents edits to a changed selection during prompting, **not** all races between independent clients. Folder creation and item creation are two requests, not an atomic transaction.

## What happens during a write

1. The CLI handles hidden input and confirmation. The agent requires a full unlock, server authorization and a matching policy rule. For an edit or deletion it checks the selected ID, type and revision again after confirmation.
2. The agent builds the payload from a fresh raw sync response, copying only the containers being modified. It preserves unknown fields, organization and item keys and encrypted password history. A stale session cannot publish a later response.
3. Before submitting an edit or trash request, the agent retires the item from local reads and any protected cache. For an SSH item it also updates the signing identities. If retirement fails before submission, the request is not sent. If the outcome is uncertain the item may remain absent locally until sync.
4. An expired access token can trigger a retry of the snapshot **GET**, not the mutation. After a lost acknowledgement, sync and inspect the result before deciding whether to retry. An agent connection failure before sending means the request was not submitted.
5. If creation is acknowledged but the following sync fails, the CLI returns the created `id` and `syncPending: true` (and `publicKey` and `fingerprint` for SSH). Run `mbw sync`; do not repeat the creation.

## Verification

`host/vault_cli_e2e.mbtx` drives the real CLI/agent. The isolated second client reads fresh server JSON, checks decrypted values, untouched ciphertext and history, and checks `deletedDate` after removal. A second editor runs while confirmation is pending to test stale removal. Writes while locked or without usable server authorization must fail. A locally unlocked enrollment can recover authorization with a valid refresh token; it never queues an offline write. `--rbw` additionally decrypts the edited login in an isolated rbw 1.15.0 profile. Run TLS/launchd separately from the HTTP rbw oracle, as described in [the release checklist](release-checklist.md).
