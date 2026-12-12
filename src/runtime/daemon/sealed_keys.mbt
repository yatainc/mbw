///|
/// SSH keys are sealed between uses. While unlocked, the session key and
/// ciphertext share an address space; sealing is not process isolation.
pub(all) struct SealedSshKey {
  /// AES-GCM ciphertext of the serialized private key.
  encrypted : Bytes
  /// 12-byte GCM nonce.
  nonce : Bytes
  /// The public key (for fingerprinting — not sensitive).
  public : @keys.SshPublicKey
  /// Cached public key blob (L-12: avoid recompute per request).
  blob : Bytes
  /// Key comment.
  comment : String
}

///|
/// Error type for sealed key operations.
pub suberror SealError {
  /// Failed to generate or use session key material.
  KeyError(String)
  /// GCM authentication failed (tampered or wrong key).
  AuthFailed
  /// Serialization/deserialization failed.
  BadFormat(String)
}

///|
/// Generated on unlock and wiped when the session is retired.
pub struct SessionKeys {
  /// 32-byte AES-256 key.
  key : @aes.Cipher
}

///|
/// Generate a new session key from the system CSPRNG.
pub fn SessionKeys::generate() -> SessionKeys raise SealError {
  let raw : Bytes = @moonseed.bytes(32, @system.source) catch {
    _ => raise KeyError("cannot read system randomness")
  }
  let cipher = @aes.Cipher::new(raw) catch {
    _ => raise KeyError("bad session key length")
  }
  { key: cipher, }
}

///|
/// Session format: fixed-width Ed25519 halves or five length-prefixed RSA
/// components. These are byte strings, not normalized SSH mpints.
fn serialize_private(key : @keys.SshPrivateKey) -> Bytes {
  match key {
    Ed25519(seed, public) => {
      let bytes : Array[Byte] = [b'e', b'd']
      bytes.push_iter(seed.iter())
      bytes.push_iter(public.iter())
      Bytes::from_array(bytes)
    }
    Rsa(n, e, d, p, q) => {
      let buf = @wire.WireBuf::new()
      for tag in b"rsa" {
        buf.write_byte(tag)
      }
      for component in [n, e, d, p, q] {
        buf.write_string(component)
      }
      buf.bytes()
    }
  }
}

///|
/// Deserialize a private key from sealed bytes.
fn deserialize_private(data : Bytes) -> @keys.SshPrivateKey raise SealError {
  if data.length() < 2 {
    raise BadFormat("too short")
  }
  if data.strip_prefix(b"ed") is Some(body) {
    guard body.length() == 64 else { raise BadFormat("bad ed25519 length") }
    return Ed25519(body[:32].to_owned(), body[32:].to_owned())
  }
  guard data.has_prefix(b"rsa") else { raise BadFormat("unknown key tag") }
  let reader = @wire.Reader::of(data, pos=3)
  let component = () => {
    guard reader.remaining() >= 4 else { raise BadFormat("truncated rsa") }
    reader.read_string() catch {
      _ => raise BadFormat("truncated rsa component")
    }
  }
  let n = component()
  let e = component()
  let d = component()
  let p = component()
  let q = component()
  Rsa(n, e, d, p, q)
}

///| Seal a private key with the session key.

///|
/// Returns the sealed form (ciphertext + nonce + public key).
pub fn seal_key(
  session : SessionKeys,
  key : @keys.SshPrivateKey,
  comment : String,
) -> SealedSshKey raise SealError {
  let plain = serialize_private(key)
  let nonce : Bytes = @moonseed.bytes(12, @system.source) catch {
    _ => raise KeyError("cannot generate nonce")
  }
  let gcm = @gcm.Gcm::new(session.key) catch {
    _ => raise KeyError("cannot create GCM")
  }
  let ct = gcm.seal(nonce~, plain~)
  let public_key = key.public()
  {
    encrypted: ct,
    nonce,
    public: public_key,
    blob: public_key.to_blob(),
    comment,
  }
}

///|
/// Callers should sign immediately and drop the result.
pub fn unseal_key(
  session : SessionKeys,
  sk : SealedSshKey,
) -> @keys.SshPrivateKey raise SealError {
  let gcm = @gcm.Gcm::new(session.key) catch {
    _ => raise KeyError("cannot create GCM")
  }
  let nonce = sk.nonce
  let cipher = sk.encrypted
  let plain = gcm.open(nonce~, cipher~) catch { _ => raise AuthFailed }
  deserialize_private(plain)
}

///|
/// Wipe the session key (call on lock).
pub fn SessionKeys::wipe(self : SessionKeys) -> Unit {
  self.key.wipe()
}
