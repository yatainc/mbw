///| ECIES for the Touch ID unlock (P1.13, rbw PR #374 model).
///|
///| Wrap: the 64-byte user key is encrypted to a Secure Enclave P-256
///| public key using ECIES (ephemeral P-256 keypair → ECDH → HKDF-SHA256
///| → AES-256-GCM). Only the SE can unwrap (the private key never leaves
///| the enclave; each use requires Touch ID).
///|
///| The SE private key operations happen in the Swift helper
///| (cmd/mbw-se-helper) — this module only handles the crypto side,
///| which is testable on any platform (deterministic with a fixed
///| ephemeral key and a fixed shared secret).

///| The wrapped user key: what the agent holds in memory.
#derive(Debug)
pub(all) struct WrappedUserKey {
  ///| The ephemeral ECDH public key (uncompressed P-256 point, 65 bytes).
  ephemeral_public : Bytes
  ///| The AES-256-GCM nonce (12 bytes).
  nonce : Bytes
  ///| The AES-256-GCM ciphertext + tag (16-byte tag appended).
  ciphertext : Bytes
}

pub suberror BiometryError {
  ///| ECIES crypto failure (wrong key sizes, decryption failure).
  Crypto(String)
  ///| The wrapped key is malformed.
  Malformed(String)
}

fn sha256() -> () -> &@spec.Hash {
  fn() -> &@spec.Hash { @sha2.Hasher::new(kind = @sha2.Kind::Sha256) }
}

///| Derive the AES-256-GCM key from the ECDH shared secret.
///| HKDF-SHA256 with the ephemeral public key as salt (domain separation).
///| Returns (prk, aes_key) — prk is needed for nonce derivation.
fn derive_key_and_nonce(
  shared_secret : Bytes,
  ephemeral_public : Bytes
) -> (@hkdf.Prk, Bytes, Bytes) {
  let prk = @hkdf.extract(shared_secret, sha256(), salt = ephemeral_public)
  let aes_key = @hkdf.expand(prk, info = b"mbw-touchid-v1", len = 32)
  let nonce = @hkdf.expand(prk, info = b"mbw-touchid-nonce", len = 12)
  (prk, aes_key, nonce)
}

///| Wrap the 64-byte user key with a P-256 public key.
///| `ephemeral_seed` is the 32-byte seed for the ephemeral keypair —
///| deterministic in tests, random in production (@moonseed.bytes).
pub fn wrap_user_key(
  ///| The 64-byte user key (enc 32B || mac 32B).
  user_key : Bytes,
  ///| The recipient's P-256 public key (65 bytes, uncompressed point).
  se_public : Bytes,
  ///| The ephemeral private key seed (32 bytes) — deterministic in tests.
  ephemeral_seed : Bytes
) -> WrappedUserKey raise BiometryError {
  if user_key.length() != 64 {
    raise Crypto("user key must be 64 bytes")
  }
  // Generate the ephemeral keypair from the seed
  // The ECDH package works with raw byte arrays (scalar, public key)
  let eph_pub = try @ecdh.public(ephemeral_seed, curve = @curve.P256) catch {
    _ => raise Crypto("bad ephemeral seed")
  }
  // ECDH: ephemeral private × SE public
  let shared = try @ecdh.shared(ephemeral_seed, se_public, curve = @curve.P256) catch {
    _ => raise Crypto("ECDH failed")
  }
  // Derive the AES key and nonce
  let (prk, aes_key, nonce) = derive_key_and_nonce(shared, eph_pub)
  ignore(prk)
  let aes = try @aes.Cipher::new(aes_key) catch {
    _ => raise Crypto("AES init failed")
  }
  let gcm = try @gcm.Gcm::new(aes) catch {
    _ => raise Crypto("GCM init failed")
  }
  let sealed_data = gcm.seal(nonce = nonce, plain = user_key, aad = eph_pub)
  let ct : Array[Byte] = []
  for i = 0; i < sealed_data.length() - 16; i = i + 1 {
    ct.push(sealed_data[i])
  }
  let tag : Array[Byte] = []
  for i = sealed_data.length() - 16; i < sealed_data.length(); i = i + 1 {
    tag.push(sealed_data[i])
  }
  // ciphertext includes the tag (standard GCM output)
  let ct_with_tag : Array[Byte] = []
  for i = 0; i < sealed_data.length(); i = i + 1 {
    ct_with_tag.push(sealed_data[i])
  }
  {
    ephemeral_public: eph_pub,
    nonce,
    ciphertext: Bytes::from_array(ct_with_tag),
  }
}

///| Unwrap the user key with the SE private key's ECDH result.
///| `ecdh_result` is what the Swift helper returns: the shared secret
///| computed from (SE private key × ephemeral public key).
pub fn unwrap_user_key(
  wrapped : WrappedUserKey,
  ///| The ECDH shared secret from the SE helper.
  ecdh_result : Bytes
) -> Bytes raise BiometryError {
  // Derive the AES key (same derivation as wrap)
  let (_, aes_key, nonce) = derive_key_and_nonce(ecdh_result, wrapped.ephemeral_public)
  ignore(nonce)
  // Decrypt with AES-256-GCM
  let aes = try @aes.Cipher::new(aes_key) catch {
    _ => raise Crypto("AES init failed")
  }
  let gcm = try @gcm.Gcm::new(aes) catch {
    _ => raise Crypto("GCM init failed")
  }
  let plaintext = try gcm.open(
    nonce = wrapped.nonce,
    cipher = wrapped.ciphertext,
    aad = wrapped.ephemeral_public,
  ) catch {
    _ => raise Crypto("decryption failed — wrong key or tampered")
  }
  if plaintext.length() != 64 {
    raise Malformed("unwrapped key is not 64 bytes")
  }
  plaintext
}
