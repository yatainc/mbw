///|
/// Generate a new vault key. Only the public identity and the encrypted
/// OpenSSH private container cross the package boundary.
pub fn generate_vault_ed25519(
  enc_key : Bytes,
  mac_key : Bytes,
) -> (SshPublicKey, @encstring.EncString) raise {
  let seed = FixedArray::make(32, b'\x00')
  defer @spec.wipe(seed)
  @system.source.fill(seed)
  let signing = @ed25519.PrivateKey::new(Bytes::from_array(seed))
  let point = signing.public().bytes()
  let check = FixedArray::make(4, b'\x00')
  @system.source.fill(check)
  let pem = openssh_ed25519(
    signing.bytes(),
    point,
    Bytes::from_array(check),
    b"",
  )
  (
    SshPublicKey::Ed25519(point),
    @encstring.encrypt_symmetric(enc_key, mac_key, @encstring.random_iv(), pem),
  )
}

///|
fn openssh_ed25519(
  seed : Bytes,
  point : Bytes,
  check : Bytes,
  comment : Bytes,
) -> Bytes {
  let inner = @wire.WireBuf::new()
  let outer = @wire.WireBuf::new()
  // Best effort: immutable Bytes/String copies made by the codecs are GC-managed.
  defer {
    for i in 0..<inner.length() {
      inner.data[i] = b'\x00'
    }
    for i in 0..<outer.length() {
      outer.data[i] = b'\x00'
    }
  }
  for _ in 0..<2 {
    for b in check {
      inner.write_byte(b)
    }
  }
  // The algorithm and public point are encoded exactly as in the public blob.
  let blob = SshPublicKey::Ed25519(point).to_blob()
  for b in blob {
    inner.write_byte(b)
  }
  inner.write_u32(64U)
  for b in seed {
    inner.write_byte(b)
  }
  for b in point {
    inner.write_byte(b)
  }
  inner.write_string(comment)
  for i = 1; inner.length() % 8 != 0; i = i + 1 {
    inner.write_byte(i.to_byte())
  }
  for b in b"openssh-key-v1\x00" {
    outer.write_byte(b)
  }
  outer.write_string(b"none")
  outer.write_string(b"none")
  outer.write_string(b"")
  outer.write_u32(1U)
  outer.write_string(blob)
  outer.write_string(inner.bytes())
  let encoded = @base64.encode(outer.bytes())
  let pem = StringBuilder()
  pem.write_string("-----BEGIN OPENSSH PRIVATE KEY-----\n")
  for i = 0; i < encoded.length(); i = i + 70 {
    pem.write_string(encoded[i:(i + 70).min(encoded.length())].to_owned())
    pem.write_string("\n")
  }
  pem.write_string("-----END OPENSSH PRIVATE KEY-----\n")
  @utf8.encode(pem.to_string())
}
