///|
/// Transient material for sealing, never a CLI response.
pub struct VaultKey {
  priv_ : @keys.SshPrivateKey
  comment : String
}

///|
pub(all) struct LoadSshKeysResult {
  keys : Array[VaultKey]
  failed : Array[(String, String)]
}

///|
/// One unreadable entry must not prevent loading the rest of the vault.
pub fn load_ssh_keys(
  sync : @api.SyncData,
  vault_keys : @vault.VaultKeys,
) -> LoadSshKeysResult {
  let keys = []
  let failed = []
  for entry in sync.cipher_entries {
    if entry.cipher_type != 5 {
      continue
    }
    match load_ssh_key(entry, vault_keys) {
      Ok(key) => keys.push(key)
      Err(reason) => failed.push((entry.id, reason))
    }
  }
  { keys, failed, }
}

///|
/// Only fixed diagnostics may reach the caller. Never forward parser errors.
fn load_ssh_key(
  entry : @api.SyncCipherEntry,
  vault_keys : @vault.VaultKeys,
) -> Result[VaultKey, String] {
  guard entry.ssh_private_key is Some(encoded) else {
    return Err("no private key")
  }
  let key = @vault.keys_for_cipher(vault_keys, entry.organization_id, entry.key) catch {
    _ => return Err("key hierarchy failure")
  }
  let bytes = @encstring.EncString::parse(encoded).decrypt_symmetric(
    key.enc_key,
    key.mac_key,
  ) catch {
    _ => return Err("decryption failed")
  }
  let text = @utf8.decode(bytes) catch { _ => return Err("invalid UTF-8") }
  let (priv_, comment) = @keys.parse_openssh_private_with_comment(text) catch {
    _ => return Err("not an OpenSSH private key")
  }
  Ok({ priv_, comment, })
}
