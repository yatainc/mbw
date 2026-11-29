///| OpenSSH private key container format ("openssh-key-v1", the
///| `-----BEGIN OPENSSH PRIVATE KEY-----` format). Bitwarden SSH key items
///| store private keys in this form (rbw: `ssh_key::PrivateKey::from_openssh`).
///|
///| Layout after PEM decode:
///|   string("openssh-key-v1") string(ciphername) string(kdfname)
///|   string(kdfoptions) u32(nkeys) string(pubblob) string(privblob)
///| privblob: u32 checkint u32 checkint string(keytype) fields... padding
///|   ed25519 fields: string pub(32) string seed(32) string comment
///|   rsa fields:      mpint n e d iqmp p q, string comment

///| A parsed SSH private key.
pub enum SshPrivateKey {
  ///| `ssh-ed25519`: (seed 32B, public point A 32B). The wire form
  ///| carries seed||A as a 64-byte private half.
  Ed25519(Bytes, Bytes)
  ///| `ssh-rsa`: (n, e, d, p, q) in minimal-magnitude form.
  Rsa(Bytes, Bytes, Bytes, Bytes, Bytes)
}

///| The matching public key.
pub fn SshPrivateKey::public(self : SshPrivateKey) -> SshPublicKey {
  match self {
    Ed25519(_, a) => Ed25519(a)
    Rsa(e_n, e_e, _d, _p, _q) => {
      ignore(e_e)
      // n is the first component
      Rsa(e_e, e_n)
    }
  }
}

///| Parse the OpenSSH private key container. Only unencrypted keys are
///| supported — Bitwarden items are unencrypted once the EncString is
///| decrypted; an encrypted container is an error, not a feature.
///| Parse the container; returns the key and its embedded comment.
pub fn parse_openssh_private_with_comment(
  text : String
) -> (SshPrivateKey, String) raise KeyError {
  let b = @utf8.encode(text)
  let begin = @utf8.encode("-----BEGIN OPENSSH PRIVATE KEY-----")
  let end = @utf8.encode("-----END OPENSSH PRIVATE KEY-----")
  if b.length() < begin.length() + end.length() {
    raise Unexpected("not an openssh private key")
  }
  let body : Array[Byte] = []
  // Take the bytes between the markers, skipping newlines.
  let mut pos = 0
  // skip to the first newline after the BEGIN marker
  while pos < b.length() && b[pos] != b'\n' {
    pos = pos + 1
  }
  pos = pos + 1
  while pos < b.length() {
    // stop at the END marker
    if has_prefix_at(b, pos, end) {
      break
    }
    if b[pos] != b'\n' && b[pos] != b'\r' {
      body.push(b[pos])
    }
    pos = pos + 1
  }
  if body.length() == 0 {
    raise Unexpected("empty private key body")
  }
  let b64 = try @utf8.decode(Bytes::from_array(body)) catch {
    _ => raise Unexpected("bad base64 in private key")
  }
  let blob = try @base64.decode(b64, ignore_whitespace = true) catch {
    _ => raise Malformed("bad base64 in private key")
  }
  parse_container(blob)
}

fn has_prefix_at(b : Bytes, at : Int, prefix : Bytes) -> Bool {
  if at + prefix.length() > b.length() {
    return false
  }
  for i = 0; i < prefix.length(); i = i + 1 {
    if b[at + i] != prefix[i] {
      return false
    }
  }
  true
}

fn parse_container(blob : Bytes) -> (SshPrivateKey, String) raise KeyError {
  // The container magic is raw bytes ("openssh-key-v1"), NOT length-prefixed.
  // AUTH_MAGIC is "openssh-key-v1\0" — the trailing NUL is part of the magic.
  let magic_len : Int = 15
  if blob.length() < magic_len || has_prefix_at(blob, 0, b"openssh-key-v1") == false || blob[14] != b'\x00' {
    raise Unexpected("bad magic")
  }
  let r = @wire.Reader::of(blob, pos = magic_len)
  let ciphername = try r.read_string() catch { _ => raise Truncated }
  let kdfname = try r.read_string() catch { _ => raise Truncated }
  let _kdfoptions = try r.read_string() catch { _ => raise Truncated }
  let nkeys = try r.read_u32() catch { _ => raise Truncated }
  if ciphername != b"none" || kdfname != b"none" {
    raise Unexpected("encrypted private keys are not supported")
  }
  if nkeys != 1U {
    raise Unexpected("expected exactly 1 key, got \{nkeys}")
  }
  let _pubblob = try r.read_string() catch { _ => raise Truncated }
  let privblob = try r.read_string() catch { _ => raise Truncated }
  let pr = @wire.Reader::of(privblob)
  let check1 = try pr.read_u32() catch { _ => raise Truncated }
  let check2 = try pr.read_u32() catch { _ => raise Truncated }
  if check1 != check2 {
    raise Malformed("checkint mismatch — corrupted private key")
  }
  let keytype = try pr.read_string() catch { _ => raise Truncated }
  match keytype {
    b"ssh-ed25519" => {
      let a = try pr.read_string() catch { _ => raise Truncated }
      // OpenSSH stores the private half as seed(32) || pk(32) — 64 bytes.
      let sk = try pr.read_string() catch { _ => raise Truncated }
      if a.length() != 32 || sk.length() != 64 {
        raise Malformed("ed25519 key material must be 32/64 bytes")
      }
      let seed : Array[Byte] = []
      for i = 0; i < 32; i = i + 1 {
        seed.push(sk[i])
      }
      // consistency: the trailing half repeats the public point
      let mut ok = true
      for i = 0; i < 32; i = i + 1 {
        if sk[32 + i] != a[i] {
          ok = false
        }
      }
      if! ok {
        raise Malformed("ed25519 public key mismatch in private section")
      }
      (Ed25519(Bytes::from_array(seed), a), read_comment(pr))
    }
    b"ssh-rsa" => {
      let n = try pr.read_mpint() catch { _ => raise Truncated }
      let e = try pr.read_mpint() catch { _ => raise Truncated }
      let d = try pr.read_mpint() catch { _ => raise Truncated }
      let iqmp = try pr.read_mpint() catch { _ => raise Truncated }
      let p = try pr.read_mpint() catch { _ => raise Truncated }
      let q = try pr.read_mpint() catch { _ => raise Truncated }
      ignore(iqmp)
      (Rsa(n, e, d, p, q), read_comment(pr))
    }
    other => {
      let name = try @utf8.decode(other) catch { _ => "<binary>" }
      raise UnknownKey(name)
    }
  }
}

///| The trailing comment string of a private section, if present.
fn read_comment(pr : @wire.Reader) -> String {
  let c = try pr.read_string() catch { _ => b"" }
  try @utf8.decode(c) catch { _ => "" }
}

///| Parse the OpenSSH private key container (comment dropped — see
///| parse_openssh_private_with_comment).
pub fn parse_openssh_private(text : String) -> SshPrivateKey raise KeyError {
  let (key, _comment) = parse_openssh_private_with_comment(text)
  key
}
