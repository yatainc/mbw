///|
/// Tests for SSH key in-memory encryption (sealed_keys.mbt).
test "SessionKeys::generate produces a usable key" {
  let sk = SessionKeys::generate() catch { _ => fail("generate failed") }
  // Generate should succeed and produce a cipher
  ignore(sk)
}

///|
test "seal/unseal Ed25519 roundtrip" {
  // Build a test Ed25519 key: seed(32) + pub(32)
  let seed : Bytes = @hex.decode(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  )
  let pub_ : Bytes = @hex.decode(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  )
  let key : @keys.SshPrivateKey = Ed25519(seed, pub_)

  let session = SessionKeys::generate() catch {
    _ => fail("session key generation failed")
  }

  let sk_result = seal_key(session, key, "test-key") catch {
    _ => fail("seal failed")
  }

  // Verify the sealed form doesn't contain the plaintext seed
  let sk_bytes = sk_result.encrypted
  let seed_hex = @hex.encode(seed)
  let sk_hex = @hex.encode(sk_bytes)
  if sk_hex.contains(seed_hex) {
    fail("encrypted form contains plaintext seed!")
  }

  // Unseal and verify roundtrip
  let recovered = unseal_key(session, sk_result) catch {
    _ => fail("unseal failed")
  }
  match recovered {
    Ed25519(s, p) => {
      assert_eq(@hex.encode(s), @hex.encode(seed))
      assert_eq(@hex.encode(p), @hex.encode(pub_))
    }
    _ => fail("wrong key type after unseal")
  }
  assert_eq(sk_result.comment, "test-key")
}

///|
test "seal/unseal with wrong session key fails" {
  let seed : Bytes = @hex.decode(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  )
  let pub_ : Bytes = @hex.decode(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  )
  let key : @keys.SshPrivateKey = Ed25519(seed, pub_)

  let session1 = SessionKeys::generate() catch {
    _ => fail("session1 generation failed")
  }
  let session2 = SessionKeys::generate() catch {
    _ => fail("session2 generation failed")
  }

  let sk_result = seal_key(session1, key, "test") catch {
    _ => fail("seal failed")
  }

  // Try to unseal with a different session key — should fail
  let result : String = try {
    let _ = unseal_key(session2, sk_result)
    "unlocked"
  } catch {
    AuthFailed => "auth-failed"
    _ => "other-error"
  }
  assert_eq(result, "auth-failed")
}

///|
test "seal produces different ciphertext each time (random nonce)" {
  let seed : Bytes = @hex.decode(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  )
  let pub_ : Bytes = @hex.decode(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  )
  let key : @keys.SshPrivateKey = Ed25519(seed, pub_)

  let session = SessionKeys::generate() catch {
    _ => fail("session generation failed")
  }

  let r1 = seal_key(session, key, "a") catch { _ => fail("seal 1 failed") }
  let r2 = seal_key(session, key, "a") catch { _ => fail("seal 2 failed") }

  // Nonces should differ (random)
  assert_eq(r1.nonce != r2.nonce, true)
  // Ciphertexts should differ (different nonce)
  assert_eq(r1.encrypted != r2.encrypted, true)
}

///|
test "SessionKeys::wipe" {
  let session = SessionKeys::generate() catch { _ => fail("generation failed") }
  // Wipe should not crash
  session.wipe()
}

///|
test "session key encoding keeps exact tags, RSA component order and leading bytes" {
  let ed : @keys.SshPrivateKey = Ed25519(Bytes::make(32, 1), Bytes::make(32, 2))
  assert_true(
    serialize_private(ed) == b"ed" + Bytes::make(32, 1) + Bytes::make(32, 2),
  )
  let rsa : @keys.SshPrivateKey = Rsa(b"\x80", b"\x00e", b"d", b"p", b"q")
  let encoded = b"rsa\x00\x00\x00\x01\x80\x00\x00\x00\x02\x00e\x00\x00\x00\x01d\x00\x00\x00\x01p\x00\x00\x00\x01q"
  assert_true(serialize_private(rsa) == encoded)
  assert_true(
    deserialize_private(encoded) is Rsa(b"\x80", b"\x00e", b"d", b"p", b"q"),
  )
}

///|
test "seal/unseal RSA roundtrip" {
  // L-10: RSA path was untested (only Ed25519 had roundtrip tests)
  let mk = (n : Int32) => {
    @moonseed.bytes(n, @system.source) catch {
      _ => fail("random bytes failed")
    }
  }
  let key : @keys.SshPrivateKey = Rsa(mk(64), mk(3), mk(64), mk(32), mk(32))
  let session = SessionKeys::generate() catch {
    _ => fail("session generation failed")
  }
  let sk = seal_key(session, key, "rsa-test") catch { _ => fail("seal failed") }
  let recovered = unseal_key(session, sk) catch { _ => fail("unseal failed") }
  match recovered {
    Rsa(n, e, d, p, q) => {
      assert_eq(n.length(), 64)
      assert_eq(e.length(), 3)
      assert_eq(d.length(), 64)
      assert_eq(p.length(), 32)
      assert_eq(q.length(), 32)
    }
    _ => fail("wrong key type after unseal (expected Rsa)")
  }
}

///|
test "deserialize_private rejects garbage" {
  // L-10: BadFormat branches were untested
  let bad_inputs : Array[Bytes] = [
    b"",
    b"x",
    b"ed" + Bytes::make(65, b'\x00'),
    b"rsa\xff\xff\xff\xff",
    b"rsa\x00\x00\x00\x02x",
    b"rsa\x00\x00\x00\x01x\x00\x00",
  ]
  for bad in bad_inputs {
    let rejected = try {
      ignore(deserialize_private(bad))
      false
    } catch {
      BadFormat(_) => true
      _ => false
    }
    assert_true(rejected)
  }
}
