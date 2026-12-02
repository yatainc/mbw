///| SSH signing glue (P1.7): mooncrypt signers wrapped in SSH signature

///| wire format, plus the rsa-sha2 flag handling the agent needs.

///|

///| SHA-1 signatures are refused on principle (AGENTS.md: Ed25519 +

///| RSA-SHA2 only — kierandrewett precedent), so a sign request without a

///| SHA2 flag for an RSA key is an error, not a fallback.

///|
/// Signature algorithm names as they appear on the wire.
pub const SIG_ED25519 : String = "ssh-ed25519"

///|
pub const SIG_RSA_SHA2_256 : String = "rsa-sha2-256"

///|
pub const SIG_RSA_SHA2_512 : String = "rsa-sha2-512"

///|
/// ssh-agent sign request flags (draft-miller-ssh-agent §3).
pub const FLAG_RSA_SHA2_256 : UInt32 = 2U

///|
pub const FLAG_RSA_SHA2_512 : UInt32 = 4U

///|
pub suberror SignError {
  /// The key type cannot sign, or the flags request an unsupported
  ///| algorithm (e.g. SHA-1 for RSA).
  Unsupported(String)
}

///| Sign with an ed25519 seed (32 bytes) over `data`; returns the SSH

///|
/// signature blob: `string("ssh-ed25519") + string(sig 64B)`.
pub fn sign_ed25519(seed : Bytes, data : Bytes) -> Bytes raise SignError {
  if seed.length() != 32 {
    raise Unsupported("ed25519 seed must be 32 bytes")
  }
  let key = @ed25519.PrivateKey::new(seed) catch {
    _ => raise Unsupported("bad ed25519 seed")
  }
  let sig = key.sign(data)
  let w = @wire.WireBuf::new()
  w.write_string(@utf8.encode(SIG_ED25519))
  w.write_string(sig)
  w.bytes()
}

///| Sign with an RSA key (n, e, d in minimal-magnitude form) using the

///| algorithm selected by the agent flags; returns the SSH signature blob:

///|
/// `string(algo) + string(sig)` (R9: string, not mpint).
pub fn sign_rsa(
  n : Bytes,
  e : Bytes,
  d : Bytes,
  data : Bytes,
  flags : UInt32,
) -> Bytes raise SignError {
  let digest : @rsa.Digest = if (flags & FLAG_RSA_SHA2_512) != 0U {
    @rsa.Digest::Sha512
  } else if (flags & FLAG_RSA_SHA2_256) != 0U {
    @rsa.Digest::Sha256
  } else {
    // SHA-1 ("ssh-rsa") is refused on principle (AGENTS.md security
    // stance; kierandrewett does the same).
    raise Unsupported("RSA signing requires a SHA2 flag (SHA-1 refused)")
  }
  let algo : String = if (flags & FLAG_RSA_SHA2_512) != 0U {
    SIG_RSA_SHA2_512
  } else {
    SIG_RSA_SHA2_256
  }
  let key = @rsa.PrivateKey::new(n, e, d, digest~, scheme=@rsa.Scheme::Pkcs1) catch {
    _ => raise Unsupported("bad rsa key material")
  }
  let sig = key.sign(data)
  let w = @wire.WireBuf::new()
  w.write_string(@utf8.encode(algo))
  // R9 fix: RFC 4253 6.6 RSA signature is a STRING, not an mpint.
  // write_mpint prepends 0x00 when top byte >= 0x80 (~1/3 chance),
  // making the sig 257 bytes instead of 256. OpenSSH rejects with
  // SSH_ERR_KEY_BITS_MISMATCH.
  w.write_string(sig)
  w.bytes()
}
