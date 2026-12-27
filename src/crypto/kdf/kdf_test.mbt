///| Black-box tests for `@kdf`. Oracles: RFC vectors for the primitives,

///| OpenSSL for the composition (host/gen_kdf_fixture.mbtx), unit

///| tests for conversions.

///|
/// Repeat a byte n times (test fixture helper).
fn rep(b : Byte, n : Int32) -> Bytes {
  let a : Array[Byte] = []
  for i = 0; i < n; i = i + 1 {
    a.push(b)
  }
  Bytes::from_array(a)
}

///|
test "pbkdf2 wiring: known vector (c=1)" {
  // PBKDF2-HMAC-SHA256("password", "salt", 1, 32)
  let k = @pbkdf2.key(
    b"password",
    b"salt",
    fn() -> &@spec.Hash { @sha2.Hasher::new(kind=@sha2.Kind::Sha256) },
    rounds=1,
    len=32,
  )
  assert_eq(
    @hex.encode(k),
    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
  )
}

///|
test "argon2id wiring: RFC 9106 §5 vector (mooncrypt-pinned)" {
  // RFC 9106: 32-byte password of 0x01, 16-byte salt of 0x02, 8-byte secret
  // of 0x03, 12-byte associated data of 0x04, m=32 KiB, t=3, p=4, tag=32B.
  let tag = @argon2.key(
    rep(b'\x01', 32),
    rep(b'\x02', 16),
    secret=rep(b'\x03', 8),
    ad=rep(b'\x04', 12),
    kind=@argon2.Kind::Argon2id,
    params={ memory: 32, passes: 3, lanes: 4, },
    len=32,
  )
  assert_eq(
    @hex.encode(tag),
    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
  )
}

///|
test "argon2_params: MiB to KiB conversion" {
  let p = @kdf.argon2_params(64, 3, 4)
  assert_eq(p.memory, 65536)
  assert_eq(p.passes, 3)
  assert_eq(p.lanes, 4)
}

///|
const FIXTURE_MASTER : String = "d24a56b80f136deb9c2b6bca828e14020938f29effdac77aecbb4ff67628d487"

///|
const FIXTURE_AUTH : String = "15639699c13a848c108e831afc2e74d9727ba7b1855c5e2ae39c69d04153b256"

///|
const FIXTURE_ENC : String = "97b63d2ed04e60433d29ccc3aa02d4f4ae9f3aab3986fe3b74ef542f5c8e0294"

///|
const FIXTURE_MAC : String = "c6c63a56c2becd9e7bc0da7c74e3d6bf45dd48016429ec387519c1f5452121e4"

///|
test "derive_keys composition (pbkdf2): matches openssl oracle" {
  // Fixture: email "User@Example.com " (exercises trim + lowercase),
  // password "correct horse battery staple", 10000 iterations.
  // Regenerated/verified by host/gen_kdf_fixture.mbtx (openssl).
  let keys = @kdf.derive_keys(
    "User@Example.com ",
    "correct horse battery staple",
    @kdf.Pbkdf2Sha256(10000),
  )
  assert_eq(@hex.encode(keys.master_key), FIXTURE_MASTER)
  assert_eq(@hex.encode(keys.auth_hash), FIXTURE_AUTH)
  assert_eq(@hex.encode(keys.enc_key), FIXTURE_ENC)
  assert_eq(@hex.encode(keys.mac_key), FIXTURE_MAC)
}

///|
test "derive_keys rejects zero iterations" {
  let outcome : String = try {
    let _ = @kdf.derive_keys("a@b.c", "pw", @kdf.Pbkdf2Sha256(0))
    "ok"
  } catch {
    e =>
      match e {
        @kdf.ZeroIterations => "zero"
        _ => "other-error"
      }
  }
  assert_eq(outcome, "zero")
}

///|
test "derive_keys rejects tiny argon2 memory" {
  // RFC 9106 floor: m(KiB) >= 8 * p. 1 MiB = 1024 KiB < 8 * 256.
  let outcome : String = try {
    let _ = @kdf.derive_keys("a@b.c", "pw", @kdf.Argon2id(1, 3, 256))
    "ok"
  } catch {
    e =>
      match e {
        @kdf.Argon2ParamsTooSmall => "too-small"
        _ => "other-error"
      }
  }
  assert_eq(outcome, "too-small")
}
