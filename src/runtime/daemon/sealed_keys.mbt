///| SSH key in-memory encryption (Phase D).

///|

///| SSH private keys are stored in memory encrypted with a per-session

///| AES-256-GCM key. The plaintext key exists ONLY during the signature

///| computation (microseconds). This reduces the attack window from

///| "always in plaintext" to "μs during signing".

///|

///| The session key is generated on unlock and dropped on lock.

///| Both the encrypted keys and the session key are in process memory,

///| but:

///|   - a crash dump contains ciphertext (harder to use than plaintext)

///|   - an intermittent memory read likely sees only ciphertext

///|   - a root attacker can get both — this is the documented limit

///|     (mitigation strategy per AGENTS.md §Touch ID 軽減策)

///| A session-encrypted SSH private key.

///| `encrypted` is AES-256-GCM(sealed) of the serialized private key

///|
/// components. `nonce` is the GCM nonce for this entry.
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
/// The session key material for in-memory encryption.

///| L-R3-13: pub (not pub(all)) — the key field is package-private so

///|
/// seal/unseal/wipe are the only access paths (enforces H-3/M-10 discipline).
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

///| Serialize a private key to bytes for sealing.

///| Ed25519: "ed" || seed(32) || pub(32) = 66 bytes.

///|
/// RSA: "rsa" || n || e || d || p || q (length-prefixed).
fn serialize_private(key : @keys.SshPrivateKey) -> Bytes {
  match key {
    Ed25519(seed, pub_) => {
      // 2-byte tag + 32 + 32 = 66 bytes
      let out : Array[Byte] = []
      out.push(b'e')
      out.push(b'd')
      for i = 0; i < seed.length(); i = i + 1 {
        out.push(seed[i])
      }
      for i = 0; i < pub_.length(); i = i + 1 {
        out.push(pub_[i])
      }
      Bytes::from_array(out)
    }
    Rsa(n, e, d, p, q) => {
      // "rsa" || u32(n) || n || u32(e) || e || u32(d) || d || u32(p) || p || u32(q) || q
      let buf : Array[Byte] = []
      buf.push(b'r')
      buf.push(b's')
      buf.push(b'a')
      let append = (b : Bytes) => {
        let len = b.length()
        buf.push(((len >> 24) & 0xFF).to_byte())
        buf.push(((len >> 16) & 0xFF).to_byte())
        buf.push(((len >> 8) & 0xFF).to_byte())
        buf.push((len & 0xFF).to_byte())
        for i = 0; i < b.length(); i = i + 1 {
          buf.push(b[i])
        }
      }
      append(n)
      append(e)
      append(d)
      append(p)
      append(q)
      Bytes::from_array(buf)
    }
  }
}

///|
/// Deserialize a private key from sealed bytes.
fn deserialize_private(data : Bytes) -> @keys.SshPrivateKey raise SealError {
  if data.length() < 2 {
    raise BadFormat("too short")
  }
  if data[0] == b'e' && data[1] == b'd' {
    // Ed25519: 2 + 32 + 32 = 66
    if data.length() != 66 {
      raise BadFormat("bad ed25519 length")
    }
    let seed : Array[Byte] = []
    let pub_ : Array[Byte] = []
    for i = 2; i < 34; i = i + 1 {
      seed.push(data[i])
    }
    for i = 34; i < 66; i = i + 1 {
      pub_.push(data[i])
    }
    Ed25519(Bytes::from_array(seed), Bytes::from_array(pub_))
  } else if data.length() >= 3 &&
    data[0] == b'r' &&
    data[1] == b's' &&
    data[2] == b'a' {
    // RSA
    let mut pos = 3
    let read_component = () => {
      if pos + 4 > data.length() {
        raise BadFormat("truncated rsa")
      }
      let len = (data[pos].to_int() << 24) |
        (data[pos + 1].to_int() << 16) |
        (data[pos + 2].to_int() << 8) |
        data[pos + 3].to_int()
      pos = pos + 4
      if pos + len > data.length() {
        raise BadFormat("truncated rsa component")
      }
      let comp : Array[Byte] = []
      for i = pos; i < pos + len; i = i + 1 {
        comp.push(data[i])
      }
      pos = pos + len
      Bytes::from_array(comp)
    }
    let n = read_component()
    let e = read_component()
    let d = read_component()
    let p = read_component()
    let q = read_component()
    Rsa(n, e, d, p, q)
  } else {
    raise BadFormat("unknown key tag")
  }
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

///| Unseal a private key (decrypt + parse).

///| The plaintext exists only in this function's scope.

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

///| M-R3-3: Bytes is immutable in MoonBit — cannot zero in place.

///| Documented limitation: plaintext key material relies on GC

///| collection (non-deterministic timing). The sealed (encrypted)

///| form is the only persistent representation. Session key uses

///| Cipher::wipe() which IS supported by mooncrypt.

///| M-R3-3: Zero a Bytes buffer (immutable workaround: to_array →

///| mutate → from_array). Returns a zeroed copy; the original remains

///| until GC (documented limitation — MoonBit has no in-place mutation

///| for Bytes). Use this for plaintext key material that will be

///|
/// immediately dropped.
pub fn wipe_bytes(b : Bytes) -> Bytes {
  let arr = b.to_array()
  for i = 0; i < arr.length(); i = i + 1 {
    arr[i] = b'\x00'
  }
  Bytes::from_array(arr)
}
