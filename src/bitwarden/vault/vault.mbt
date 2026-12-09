///| Bitwarden vault key hierarchy. Mirrors rbw `src/actions.rs` (`unlock`)

///| and `src/bin/rbw-agent/actions.rs` (`decrypt_cipher` key selection).

///|

///|   master_key  = KDF(password, email)                      [src/crypto/kdf]

///|   stretched   = HKDF(master) -> enc|mac                   [src/crypto/kdf]

///|   user_key    = decrypt(profile.key, stretched)           — 64B

///|   private_key = decrypt(profile.privateKey, user_key)     — PKCS#7-padded PKCS#8

///|   org_key     = RSA-OAEP(org.key, private_key)            — 64B

///|   item_key    = decrypt(cipher.key, user_key or org_key)  — 64B

///|

///| Field decryption uses `item_key` when the cipher carries one, else the

///| user key (or the org key for org-owned ciphers) — exactly

///| `entry_key.unwrap_or(keys)` in rbw.

///|
/// A 64-byte symmetric key set: [enc 32B | mac 32B].
pub(all) struct KeySet {
  enc_key : Bytes
  mac_key : Bytes
}

///|
pub suberror VaultError {
  /// MAC verification failed on the protected user key — the master
  ///| password is wrong (rbw: IncorrectPassword).
  IncorrectPassword
  /// Malformed protected strings, key sizes, or padding.
  Malformed(String)
}

///|
/// Split a 64-byte blob into a key set.
pub fn keyset_from_bytes(data : Bytes) -> KeySet raise VaultError {
  if data.length() != 64 {
    raise Malformed(
      "symmetric key material must be 64 bytes, got \{data.length()}",
    )
  }
  { enc_key: data[0:32].to_owned(), mac_key: data[32:64].to_owned(), }
}

///|
/// Parse an EncString, mapping parse failures into VaultError.
fn parse_cs(s : String) -> @encstring.EncString raise VaultError {
  @encstring.EncString::parse(s) catch {
    _ => raise Malformed("bad EncString: \{s.length()} chars")
  }
}

///| Decrypt an EncString with a key set, mapping errors (except where the

///|
/// caller handles InvalidMac specially).
fn decrypt_cs(
  cs : @encstring.EncString,
  keys : KeySet,
  what : String,
) -> Bytes raise VaultError {
  cs.decrypt_symmetric(keys.enc_key, keys.mac_key) catch {
    _ => raise Malformed("failed to decrypt \{what}")
  }
}

///| Decrypt the profile's `Key` (protectedSymmetricKey) into the user key.

///|
/// A MAC failure here means the master password is wrong.
pub fn unwrap_user_key(
  stretched : KeySet,
  protected_key : String,
) -> KeySet raise VaultError {
  let cs = parse_cs(protected_key)
  let data = cs.decrypt_symmetric(stretched.enc_key, stretched.mac_key) catch {
    InvalidMac => raise IncorrectPassword
    _ => raise Malformed("failed to decrypt protected user key")
  }
  keyset_from_bytes(data)
}

///| Decrypt the profile's `PrivateKey` — returns the PKCS#7-padded PKCS#8

///|
/// DER blob, exactly as rbw keeps it (unpadding happens at use).
pub fn unwrap_private_key(
  user_key : KeySet,
  protected_private_key : String,
) -> Bytes raise VaultError {
  let cs = parse_cs(protected_private_key)
  decrypt_cs(cs, user_key, "protected private key")
}

///|
/// RSA-OAEP-decrypt an organization key with the padded private key blob.
pub fn unwrap_org_key(
  private_key_padded : Bytes,
  protected_org_key : String,
) -> KeySet raise VaultError {
  // rbw strips the PKCS#7 padding right before parsing the key
  // (cipherstring.rs decrypt_locked_asymmetric).
  let der = @mode.unpad(16, private_key_padded) catch {
    _ => raise Malformed("bad private key padding")
  }
  let cs = parse_cs(protected_org_key)
  let data = cs.decrypt_asymmetric(der) catch {
    _ => raise Malformed("failed to decrypt organization key")
  }
  keyset_from_bytes(data)
}

///| Unwrap a cipher's own key (`Key` field) — `account_keys` is the user key,

///|
/// or the owning org's key for org ciphers.
pub fn unwrap_item_key(
  account_keys : KeySet,
  protected_item_key : String,
) -> KeySet raise VaultError {
  let cs = parse_cs(protected_item_key)
  keyset_from_bytes(decrypt_cs(cs, account_keys, "item key"))
}

///|
/// The complete unlocked key material.
pub(all) struct VaultKeys {
  user_key : KeySet
  /// PKCS#7-padded PKCS#8 RSA private key; unpad before use.
  private_key : Bytes
  org_keys : Map[String, KeySet]
}

///| Full unlock: profile strings → all keys (rbw `actions::unlock`).

///|
/// `orgs` is (org_id, protected_key) pairs from the profile.
pub fn unlock(
  stretched : KeySet,
  protected_key : String,
  protected_private_key : String,
  orgs : Array[(String, String)],
) -> VaultKeys raise VaultError {
  unlock_with_user_key(
    unwrap_user_key(stretched, protected_key),
    protected_private_key,
    orgs,
  )
}

///|
/// Recover the vault hierarchy from an authenticated user key (e.g. Secure Enclave).
pub fn unlock_with_user_key(
  user_key : KeySet,
  protected_private_key : String,
  orgs : Array[(String, String)],
) -> VaultKeys raise VaultError {
  let private_key = unwrap_private_key(user_key, protected_private_key)
  let org_keys : Map[String, KeySet] = Map([])
  for (org_id, protected_org_key) in orgs {
    org_keys.set(org_id, unwrap_org_key(private_key, protected_org_key))
  }
  { user_key, private_key, org_keys, }
}

///| The key set that governs a cipher's fields: its own item key when

///| present, else the user key (or the org key for org-owned ciphers) —

///|
/// rbw's `entry_key.unwrap_or(keys)`.
pub fn keys_for_cipher(
  vault : VaultKeys,
  org_id : String?,
  protected_item_key : String?,
) -> KeySet raise VaultError {
  let base : KeySet = match org_id {
    Some(id) =>
      match vault.org_keys.get(id) {
        Some(k) => k
        None => raise Malformed("no key for organization \{id}")
      }
    None => vault.user_key
  }
  match protected_item_key {
    Some(k) => unwrap_item_key(base, k)
    None => base
  }
}
