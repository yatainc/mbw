///|
/// Signing tests. In-package oracles: mooncrypt verify (ed25519 public key,
/// RSA public key). The full SSH-level verification against OpenSSH is the
/// host/sign_verify.mbtx verify loop (ssh-keygen -Y verify).
fn read_sig_blob(blob : Bytes) -> (String, Bytes) {
  let r = @wire.Reader::of(blob)
  let algo = r.read_string() catch { _ => b"?" }
  let sig = r.read_string() catch { _ => b"" }
  (@utf8.decode(algo) catch { _ => "?" }, sig)
}

///|
test "sign_ed25519: SSH signature blob verifies" {
  let pk = parse_openssh_private(ED25519_PRIVATE)
  match pk {
    Ed25519(seed, a) => {
      let data = b"mbw signing test payload"
      let blob = sign_ed25519(seed, data)
      let (algo, sig) = read_sig_blob(blob)
      assert_eq(algo, "ssh-ed25519")
      assert_eq(sig.length(), 64)
      let verifier = @ed25519.PublicKey::new(a) catch { _ => abort("bad pub") }
      assert_eq(verifier.verify(data, sig), true)
      // and does not verify other data
      assert_eq(verifier.verify(b"other", sig), false)
    }
    _ => fail("expected Ed25519")
  }
}

///|
test "sign_ed25519 rejects a bad seed length" {
  let outcome : String = try {
    let _ = sign_ed25519(b"short", b"data")
    "ok"
  } catch {
    Unsupported(_) => "unsupported"
  }
  assert_eq(outcome, "unsupported")
}

///|
test "sign_rsa: rsa-sha2-256 and rsa-sha2-512 verify" {
  let pk = parse_openssh_private(RSA_PRIVATE)
  match pk {
    Rsa(n, e, d, _p, _q) => {
      let data = b"mbw rsa signing test payload"
      let cases : Array[(UInt32, String, @rsa.Digest, @sha2.Kind)] = [
        (
          FLAG_RSA_SHA2_256,
          "rsa-sha2-256",
          @rsa.Digest::Sha256,
          @sha2.Kind::Sha256,
        ),
        (
          FLAG_RSA_SHA2_512,
          "rsa-sha2-512",
          @rsa.Digest::Sha512,
          @sha2.Kind::Sha512,
        ),
      ]
      for (flags, algo, digest, kind) in cases {
        let blob = sign_rsa(n, e, d, data, flags)
        // RSA signature blob: string algo + mpint sig
        let r = @wire.Reader::of(blob)
        let algo_wire = r.read_string() catch { _ => b"?" }
        assert_eq(@utf8.decode(algo_wire) catch { _ => "?" }, algo)
        let sig = r.read_mpint() catch { _ => b"" }
        // mooncrypt's verify takes the message (it hashes with the key's digest)
        let rsa_pub = @rsa.PublicKey::new(
          n,
          e,
          digest~,
          scheme=@rsa.Scheme::Pkcs1,
        ) catch {
          _ => abort("bad rsa public key")
        }
        assert_eq(rsa_pub.verify(data, sig), true)
        assert_eq(rsa_pub.verify(b"other data", sig), false)
        ignore(kind)
      }
    }
    _ => fail("expected Rsa")
  }
}

///|
test "sign_rsa without a SHA2 flag is refused (SHA-1 policy)" {
  let pk = parse_openssh_private(RSA_PRIVATE)
  match pk {
    Rsa(n, e, d, _p, _q) => {
      let outcome : String = try {
        let _ = sign_rsa(n, e, d, b"data", 0U)
        "ok"
      } catch {
        Unsupported(_) => "unsupported"
      }
      assert_eq(outcome, "unsupported")
    }
    _ => fail("expected Rsa")
  }
}
