///| Public key tests. Oracle: ssh-keygen output generated on this machine

///| (`ssh-keygen -t ed25519|rsa`), compared line-for-line and fingerprint-

///| for-fingerprint.

///|
/// ssh-keygen -t ed25519 -N "" -C "mbw-test-ed" (this VM, 2026-11-28)
const ED25519_LINE : String = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG0n+DjxaAO+vRme3YNIsdMi65tX4dneioG52FyOwFu+ mbw-test-ed"

///|
/// ssh-keygen -lf on the same key
const ED25519_FP : String = "SHA256:wnug7NOaO2la0n9MLV8agJ+/dR4N18Cg3oiGElCtSHQ"

///| The 32-byte A, base64-decoded from the line.

///|
/// ssh-keygen -t rsa -b 2048 -N "" -C "mbw-test-rsa" (this VM, 2026-11-28)
const RSA_LINE : String = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDb1gCGbsRM/WuGFBcXENGLBLYqJP8YVNekiZnc2iaXuONTxlebW5fnPOg47IKpbcvx99lRv3TSXvL3A5vn9EHQ7cBcI5lx0i4DB81nSEq7wZOFc5e5iPa8i3GZJM3We26sKq0BpZ6KLB1KkBpRrBT1OW5FTr4aieSsUdpx+MFzs40l+mHARrNGzirzfOIQBrCiq7pSkFJoFVCyttcrwyDuHlm05BDZQoZK8IYaSAykgsQEKQEtKMNsoazqkcu5p82SjAEiMuI2BvRG0X5TMytn2Xax+GDKvgnLB7Tv5+bDJdRCT7g+Rp3nDWHCqeMLp4zIGJ2Y+ipkIlGvfNf7Sqgb mbw-test-rsa"

///|
const RSA_FP : String = "SHA256:/ahw3lvKwLOFHiz9ei2yi/hAiId/cw6+Q8o4U9E/ECQ"

///|
test "ed25519: parse line, re-encode blob, fingerprint (ssh-keygen oracle)" {
  let (key, comment) = parse_openssh_line(ED25519_LINE)
  assert_eq(comment, "mbw-test-ed")
  match key {
    Ed25519(a) => assert_eq(a.length(), 32)
    _ => fail("expected Ed25519")
  }
  // to_line reproduces the ssh-keygen line byte for byte
  assert_eq(key.to_line(comment), ED25519_LINE)
  // fingerprint matches ssh-keygen -lf
  assert_eq(key.fingerprint(), ED25519_FP)
  // blob roundtrip
  assert_eq(SshPublicKey::parse_blob(key.to_blob()) is Ed25519(_), true)
  match SshPublicKey::parse_blob(key.to_blob()) {
    Ed25519(a2) =>
      match key {
        Ed25519(a) => assert_eq(@hex.encode(a2), @hex.encode(a))
        _ => fail("unreachable")
      }
    _ => fail("unreachable")
  }
}

///|
test "rsa: parse line, fingerprint, e=65537 (ssh-keygen oracle)" {
  let (key, comment) = parse_openssh_line(RSA_LINE)
  assert_eq(comment, "mbw-test-rsa")
  match key {
    Rsa(e, n) => {
      // e is 65537 (0x010001) in minimal form
      assert_eq(@hex.encode(e), "010001")
      // 2048-bit modulus: 256 bytes
      assert_eq(n.length(), 256)
    }
    _ => fail("expected Rsa")
  }
  assert_eq(key.fingerprint(), RSA_FP)
  // blob roundtrip preserves e and n
  match SshPublicKey::parse_blob(key.to_blob()) {
    Rsa(e2, n2) =>
      match key {
        Rsa(e, n) => {
          assert_eq(@hex.encode(e2), @hex.encode(e))
          assert_eq(@hex.encode(n2), @hex.encode(n))
        }
        _ => fail("unreachable")
      }
    _ => fail("unreachable")
  }
}

///|
test "public line preserves embedded comment whitespace and accepts a missing comment" {
  let (key, _) = parse_openssh_line(ED25519_LINE)
  let (_, comment) = parse_openssh_line(
    key.to_line("  署名  key\tmac") + " \t\r\n",
  )
  assert_eq(comment, "  署名  key\tmac")
  let (bare, empty) = parse_openssh_line(key.to_line("").trim_end().to_owned())
  assert_eq(empty, "")
  assert_eq(bare.fingerprint(), ED25519_FP)
}

///|
test "line parser rejects malformed input" {
  let outcome : String = try {
    let _ = parse_openssh_line("not-a-key")
    "ok"
  } catch {
    Malformed(_) => "malformed"
    _ => "other"
  }
  assert_eq(outcome, "malformed")
  // algorithm mismatch: rsa line carrying an ed25519 blob
  let outcome2 : String = try {
    let _ = parse_openssh_line(
      "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIG0n+DjxaAO+vRme3YNIsdMi65tX4dneioG52FyOwFu+ x",
    )
    "ok"
  } catch {
    Malformed(_) => "malformed"
    _ => "other"
  }
  assert_eq(outcome2, "malformed")
}

///|
test "ed25519 private key: parse, derive public, fingerprint (ssh-keygen oracle)" {
  let pk = parse_openssh_private(ED25519_PRIVATE)
  match pk {
    Ed25519(seed, a) => {
      assert_eq(seed.length(), 32)
      assert_eq(a.length(), 32)
      // the public point matches the .pub line's blob
      let (pubkey, _comment) : (SshPublicKey, String) = parse_openssh_line(
        ED25519_LINE,
      )
      match pubkey {
        Ed25519(a2) => assert_eq(@hex.encode(a2), @hex.encode(a))
        _ => fail("unreachable")
      }
      assert_eq(pk.public().fingerprint(), ED25519_FP)
      assert_eq(pk.public().to_line("mbw-test-ed"), ED25519_LINE)
    }
    _ => fail("expected Ed25519 private key")
  }
}

///|
test "rsa private key: parse, derive public, e=65537 (ssh-keygen oracle)" {
  let pk = parse_openssh_private(RSA_PRIVATE)
  match pk {
    Rsa(n, e, _d, _p, _q) => {
      assert_eq(@hex.encode(e), "010001")
      assert_eq(n.length(), 256)
    }
    _ => fail("expected Rsa private key")
  }
  assert_eq(pk.public().fingerprint(), RSA_FP)
  assert_eq(pk.public().to_line("mbw-test-rsa"), RSA_LINE)
}

///|
test "OpenSSH armor: LF and CRLF preserve the same public key and comment" {
  for text in [ED25519_PRIVATE, RSA_PRIVATE] {
    let (key, comment) = parse_openssh_private_with_comment(text)
    let crlf = text.replace_all(old="\n", new="\r\n")
    let (other, other_comment) = parse_openssh_private_with_comment(crlf)
    assert_eq(other.public().fingerprint(), key.public().fingerprint())
    assert_eq(other_comment, comment)
  }
}

///|
test "encrypted private key is rejected" {
  let outcome : String = try {
    let _ = parse_openssh_private(ED25519_PRIVATE_ENCRYPTED)
    "ok"
  } catch {
    Unexpected(_) => "unexpected"
    _ => "other"
  }
  assert_eq(outcome, "unexpected")
}

///|
test "garbage private key is rejected" {
  let outcome : String = try {
    let _ = parse_openssh_private(
      "-----BEGIN OPENSSH PRIVATE KEY-----\nnotbase64!!\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    "ok"
  } catch {
    _ => "error"
  }
  assert_eq(outcome, "error")
}
