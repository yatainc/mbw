///| Vault-backed key source for the ssh-agent (P2L wiring).

///| Connects the bitwarden/api + crypto layers to the agent dispatcher.

///|
/// A key loaded from the vault, decrypted and ready to serve.
pub struct VaultKey {
  priv_ : @keys.SshPrivateKey
  comment : String
}

///| Load SSH keys from a sync response, decrypting with the vault keys.

///| Requires the agent to already be unlocked (the vault key hierarchy

///|
/// must be available).
pub(all) struct LoadSshKeysResult {
  keys : Array[VaultKey]
  /// (cipher_id, reason) for each entry that failed to decrypt (M5).
  failed : Array[(String, String)]
}

///|
pub fn load_ssh_keys(
  sync : @api.SyncData,
  vault_keys : @vault.VaultKeys,
) -> LoadSshKeysResult {
  let out : Array[VaultKey] = []
  let failed : Array[(String, String)] = []
  for entry in sync.cipher_entries {
    if entry.cipher_type != 5 {
      continue
    }
    let private_key_enc = match entry.ssh_private_key {
      Some(k) => k
      None => {
        failed.push((entry.id, "no private key"))
        continue
      }
    }
    let keyset = @vault.keys_for_cipher(
      vault_keys,
      entry.organization_id,
      entry.key,
    ) catch {
      _ => {
        failed.push((entry.id, "key hierarchy failure"))
        continue
      }
    }
    let private_key_text = try {
      let cs = @encstring.EncString::parse(private_key_enc)
      cs.decrypt_symmetric(keyset.enc_key, keyset.mac_key)
    } catch {
      _ => {
        failed.push((entry.id, "decryption failed"))
        continue
      }
    }
    let text = @utf8.decode(private_key_text) catch {
      _ => {
        failed.push((entry.id, "invalid UTF-8"))
        continue
      }
    }
    let key_var = @keys.parse_openssh_private_with_comment(text) catch {
      _ => {
        failed.push((entry.id, "not an OpenSSH private key"))
        continue
      }
    }
    let (key, comment) = key_var
    out.push({ priv_: key, comment, })
  }
  { keys: out, failed, }
}

///|
/// Bridge to the agent's key store.
pub fn vault_keys_to_agent_store(
  keys : Array[VaultKey],
) -> @agent.AgentKeyStore {
  let store = @agent.AgentKeyStore::new()
  for k in keys {
    // The AgentKeyStore expects raw text; we need to re-serialize or
    // use a different entry point. For now, build entries directly.
    store.entries.push({ key: k.priv_, comment: k.comment, })
  }
  store
}
