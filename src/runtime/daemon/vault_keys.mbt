///| Vault-backed key source for the ssh-agent (P2L wiring).
///| Connects the bitwarden/api + crypto layers to the agent dispatcher.

///| A key loaded from the vault, decrypted and ready to serve.
pub struct VaultKey {
  priv_ : @keys.SshPrivateKey
  comment : String
}

///| Load SSH keys from a sync response, decrypting with the vault keys.
///| Requires the agent to already be unlocked (the vault key hierarchy
///| must be available).
pub fn load_ssh_keys(
  sync : @api.SyncData,
  vault_keys : @vault.VaultKeys
) -> Array[VaultKey] {
  let out : Array[VaultKey] = []
  for entry in sync.ssh_key_entries {
    let private_key_enc = match entry.private_key {
      Some(k) => k
      None => continue
    }
    // Determine the governing key set: item key > org key > user key
    let keyset = try {
      @vault.keys_for_cipher(vault_keys, entry.organization_id, entry.key)
    } catch {
      _ => continue // can't decrypt this entry — skip it
    }
    // Decrypt the private key
    let private_key_text = try {
      let cs = @encstring.EncString::parse(private_key_enc)
      cs.decrypt_symmetric(keyset.enc_key, keyset.mac_key)
    } catch {
      _ => continue
    }
    // Parse the OpenSSH private key
    let text = try @utf8.decode(private_key_text) catch { _ => continue }
    let key_var = try {
      @keys.parse_openssh_private_with_comment(text)
    } catch {
      _ => continue
    }
    let (key, comment) = key_var
    out.push({ priv_: key, comment })
  }
  out
}

///| Bridge to the agent's key store.
pub fn vault_keys_to_agent_store(
  keys : Array[VaultKey]
) -> @agent.AgentKeyStore {
  let store = @agent.AgentKeyStore::new()
  for k in keys {
    // The AgentKeyStore expects raw text; we need to re-serialize or
    // use a different entry point. For now, build entries directly.
    store.entries.push({ key: k.priv_, comment: k.comment })
  }
  store
}
