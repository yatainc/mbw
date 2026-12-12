///| SSH public key formats (RFC 4253 / RFC 8709) as used by the

///| ssh-agent protocol and OpenSSH's authorized-keys line format.

///| Bitwarden SSH key items store keys in OpenSSH text form, so the line

///| parser/encoder is on the critical path (rbw:

///| `ssh_key::PublicKey::from_openssh`).

///|
/// A parsed SSH public key.
pub enum SshPublicKey {
  /// `ssh-ed25519`: the 32-byte point A (RFC 8709).
  Ed25519(Bytes)
  /// `ssh-rsa`: (e, n) in minimal-magnitude form.
  Rsa(Bytes, Bytes)
}

///|
/// Algorithm name on the wire / in key lines.
pub fn SshPublicKey::algorithm(self : SshPublicKey) -> String {
  match self {
    Ed25519(_) => "ssh-ed25519"
    Rsa(_, _) => "ssh-rsa"
  }
}

///|
pub suberror KeyError {
  /// Wire data truncated or a length runs past the end.
  Truncated
  /// Unknown or unsupported key type.
  UnknownKey(String)
  /// Blob does not match its declared structure.
  Malformed(String)
  /// Unexpected container content (bad magic, encrypted key, ...).
  Unexpected(String)
}

///| Encode the public key blob (as served by the agent and embedded in

///|
/// key lines / signatures): `string(algo) + algo-specific fields`.
pub fn SshPublicKey::to_blob(self : SshPublicKey) -> Bytes {
  let w = @wire.WireBuf::new()
  match self {
    Ed25519(a) => {
      w.write_string(b"ssh-ed25519")
      w.write_string(a)
    }
    Rsa(e, n) => {
      w.write_string(b"ssh-rsa")
      w.write_mpint(e)
      w.write_mpint(n)
    }
  }
  w.bytes()
}

///|
/// Parse a public key blob.
pub fn SshPublicKey::parse_blob(blob : Bytes) -> SshPublicKey raise KeyError {
  let r = @wire.Reader::of(blob)
  let algo = r.read_string() catch { _ => raise Truncated }
  match algo {
    b"ssh-ed25519" => {
      let a = r.read_string() catch { _ => raise Truncated }
      if a.length() != 32 {
        raise Malformed("ed25519 public key must be 32 bytes")
      }
      Ed25519(a)
    }
    b"ssh-rsa" => {
      let e = r.read_mpint() catch { _ => raise Truncated }
      let n = r.read_mpint() catch { _ => raise Truncated }
      Rsa(e, n)
    }
    other => {
      let name = @utf8.decode(other) catch { _ => "<binary>" }
      raise UnknownKey(name)
    }
  }
}

///|
/// Parse an OpenSSH public key line: `"<algo> <base64 blob> [comment]"`.
pub fn parse_openssh_line(
  line : String,
) -> (SshPublicKey, String) raise KeyError {
  guard line.trim_end(chars=" \t\r\n").split_once(" ") is Some((algo, rest)) else {
    raise Malformed("not an openssh public key line")
  }
  let (b64, comment) = rest.split_once(" ").unwrap_or((rest, ""))
  guard !b64.is_empty() else { raise Malformed("empty key blob") }
  let blob = @base64.decode(b64) catch { _ => raise Malformed("bad base64") }
  let key = SshPublicKey::parse_blob(blob)
  if key.algorithm()[:] != algo {
    raise Malformed("algorithm mismatch: line says \{algo}")
  }
  (key, comment.to_owned())
}

///|
/// Encode an OpenSSH public key line.
pub fn SshPublicKey::to_line(self : SshPublicKey, comment : String) -> String {
  self.algorithm() + " " + @base64.encode(self.to_blob()) + " " + comment
}

///|
/// The OpenSSH-style fingerprint: `SHA256:<base64-nopad of SHA256(blob)>`.
pub fn SshPublicKey::fingerprint(self : SshPublicKey) -> String {
  let digest = @sha2.hash(self.to_blob(), kind=@sha2.Kind::Sha256)
  "SHA256:" + @base64.encode(digest, padding=false)
}
