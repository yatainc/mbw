///|
/// Key material from the OpenSSH `openssh-key-v1` container used by vault items.
pub(all) enum SshPrivateKey {
  /// `ssh-ed25519`: (seed 32B, public point A 32B). The wire form
  ///| carries seed||A as a 64-byte private half.
  Ed25519(Bytes, Bytes)
  /// `ssh-rsa`: (n, e, d, p, q) in minimal-magnitude form.
  Rsa(Bytes, Bytes, Bytes, Bytes, Bytes)
}

///|
/// The matching public key.
pub fn SshPrivateKey::public(self : SshPrivateKey) -> SshPublicKey {
  match self {
    Ed25519(_, a) => Ed25519(a)
    Rsa(n, e, _, _, _) => Rsa(e, n)
  }
}

///|
/// After vault decryption, the OpenSSH container itself must be unencrypted.
pub fn parse_openssh_private_with_comment(
  text : String,
) -> (SshPrivateKey, String) raise KeyError {
  let begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
  let end = "-----END OPENSSH PRIVATE KEY-----"
  guard text.length() >= begin.length() + end.length() else {
    raise Unexpected("not an openssh private key")
  }
  guard text.split_once("\n") is Some((_, rest)) else {
    raise Unexpected("empty private key body")
  }
  let body = rest.split_once(end).map(pair => pair.0).unwrap_or(rest)
  guard !body.trim(chars="\r\n").is_empty() else {
    raise Unexpected("empty private key body")
  }
  let blob = @base64.decode(body, ignore_whitespace=true) catch {
    _ => raise Malformed("bad base64 in private key")
  }
  parse_container(blob)
}

///|
fn parse_container(blob : Bytes) -> (SshPrivateKey, String) raise KeyError {
  // AUTH_MAGIC includes the trailing NUL and has no length prefix.
  let magic = b"openssh-key-v1\x00"
  guard blob.has_prefix(magic) else { raise Unexpected("bad magic") }
  let r = @wire.Reader::of(blob, pos=magic.length())
  let ciphername = r.read_string() catch { _ => raise Truncated }
  let kdfname = r.read_string() catch { _ => raise Truncated }
  let _kdfoptions = r.read_string() catch { _ => raise Truncated }
  let nkeys = r.read_u32() catch { _ => raise Truncated }
  if ciphername != b"none" || kdfname != b"none" {
    raise Unexpected("encrypted private keys are not supported")
  }
  if nkeys != 1U {
    raise Unexpected("expected exactly 1 key, got \{nkeys}")
  }
  let _pubblob = r.read_string() catch { _ => raise Truncated }
  let privblob = r.read_string() catch { _ => raise Truncated }
  let pr = @wire.Reader::of(privblob)
  let check1 = pr.read_u32() catch { _ => raise Truncated }
  let check2 = pr.read_u32() catch { _ => raise Truncated }
  if check1 != check2 {
    raise Malformed("checkint mismatch — corrupted private key")
  }
  let keytype = pr.read_string() catch { _ => raise Truncated }
  match keytype {
    b"ssh-ed25519" => {
      let a = pr.read_string() catch { _ => raise Truncated }
      // OpenSSH stores the private half as seed(32) || pk(32) — 64 bytes.
      let sk = pr.read_string() catch { _ => raise Truncated }
      if a.length() != 32 || sk.length() != 64 {
        raise Malformed("ed25519 key material must be 32/64 bytes")
      }
      guard @spec.eq(sk[32:], a) else {
        raise Malformed("ed25519 public key mismatch in private section")
      }
      (Ed25519(sk[:32].to_owned(), a), read_comment(pr))
    }
    b"ssh-rsa" => {
      let n = pr.read_mpint() catch { _ => raise Truncated }
      let e = pr.read_mpint() catch { _ => raise Truncated }
      let d = pr.read_mpint() catch { _ => raise Truncated }
      let _iqmp = pr.read_mpint() catch { _ => raise Truncated }
      let p = pr.read_mpint() catch { _ => raise Truncated }
      let q = pr.read_mpint() catch { _ => raise Truncated }
      (Rsa(n, e, d, p, q), read_comment(pr))
    }
    other => {
      let name = @utf8.decode(other) catch { _ => "<binary>" }
      raise UnknownKey(name)
    }
  }
}

///|
/// The trailing comment string of a private section, if present.
fn read_comment(pr : @wire.Reader) -> String {
  let c = pr.read_string() catch { _ => b"" }
  @utf8.decode(c) catch {
    _ => ""
  }
}

///| Parse the OpenSSH private key container (comment dropped — see

///|
/// parse_openssh_private_with_comment).
pub fn parse_openssh_private(text : String) -> SshPrivateKey raise KeyError {
  let (key, _comment) = parse_openssh_private_with_comment(text)
  key
}
