///| Bitwarden `EncString` — the encrypted-string format used throughout the

///| vault (`"2.<b64 iv>|<b64 ct>|<b64 mac>"` etc.).

///| Mirrors rbw `src/cipherstring.rs`, the oracle for this module.

///|

///| Types: 0/1/3 are legacy (rbw: TooOld), 2 is AES-256-CBC + HMAC-SHA256,

///| 4 and 6 are RSA-2048-OAEP-SHA1 (6 differs only by an appended HMAC that

///| rbw ignores — so do we; per-item key selection happens one layer up, in

///| the vault key hierarchy).

///|
/// Symmetric (type 2) parts.
pub(all) struct EncSym {
  iv : Bytes
  ciphertext : Bytes
  mac : Bytes?
}

///|
/// Asymmetric (type 4/6) parts.
pub(all) struct EncAsym {
  ciphertext : Bytes
}

///|
pub(all) enum EncString {
  /// `2.<b64(iv)>|<b64(ct)>|<b64(mac)>` — the wire format requires all three.
  Symmetric(EncSym)
  /// `4.<b64(ct)>` / `6.<b64(ct)>|<ignored hmac>`.
  Asymmetric(EncAsym)
}

///|
pub suberror EncStringError {
  /// Not `<type>.<contents>`, wrong part counts, bad base64, bad lengths.
  Malformed(String)
  /// Legacy types 0/1/3 (rbw: TooOldCipherStringType).
  TooOld(Int32)
  /// Types above 6 (rbw: UnimplementedCipherStringType).
  Unimplemented(Int32)
  /// HMAC-SHA256 verification failed.
  InvalidMac
  /// PKCS#7 unpadding failed.
  BadPadding
}

///|
fn part_b64(part : StringView) -> Bytes raise EncStringError {
  @base64.decode(part) catch {
    _ => raise Malformed("bad base64")
  }
}

///|
/// Parse a wire-format EncString.
pub fn EncString::parse(s : String) -> EncString raise EncStringError {
  guard s.split_once(".") is Some((kind, body)) && !body.contains(".") else {
    raise Malformed("expected <type>.<contents>")
  }
  guard kind.length() == 1 && kind[0] is ('0'..<='9') else {
    raise Malformed("type must be a single digit")
  }
  let ty = kind[0].to_int() - b'0'.to_int()
  match ty {
    2 => {
      let parts = body.split("|").to_array()
      guard parts[:] is [iv, ciphertext, mac] else {
        raise Malformed(
          "type 2 must have exactly 3 parts (iv|ct|mac), got \{parts.length()}",
        )
      }
      Symmetric({
        iv: part_b64(iv),
        ciphertext: part_b64(ciphertext),
        mac: Some(part_b64(mac)),
      })
    }
    4 | 6 => {
      // As in rbw, the trailing signature on type 6 is not part of the RSA ciphertext.
      let first = body.split_once("|").map(pair => pair.0).unwrap_or(body)
      Asymmetric({ ciphertext: part_b64(first), })
    }
    _ => if ty < 6 { raise TooOld(ty) } else { raise Unimplemented(ty) }
  }
}

///| Serialize back to wire format. Asymmetric always serializes as `4.`

///|
/// (matching rbw's Display).
pub fn EncString::serialize(self : EncString) -> String {
  match self {
    Symmetric({ iv, ciphertext, mac, }) => {
      let mut s = "2." + @base64.encode(iv) + "|" + @base64.encode(ciphertext)
      if mac is Some(m) {
        s = s + "|" + @base64.encode(m)
      }
      s
    }
    Asymmetric({ ciphertext, }) => "4." + @base64.encode(ciphertext)
  }
}

///|
fn sha256() -> () -> &@spec.Hash {
  fn() -> &@spec.Hash { @sha2.Hasher::new(kind=@sha2.Kind::Sha256) }
}

///|
/// HMAC-SHA256 over iv || ciphertext with `mac_key`.
fn mac_iv_ct(mac_key : Bytes, iv : Bytes, ciphertext : Bytes) -> Bytes {
  @hmac.mac(mac_key, iv + ciphertext, sha256())
}

///| AES-256-CBC decrypt + PKCS#7 unpad. The block-mode library aborts on

///|
/// misaligned input, so alignment is checked here and surfaced as an error.
fn cbc_decrypt(
  enc_key : Bytes,
  iv : Bytes,
  ciphertext : Bytes,
) -> Bytes raise EncStringError {
  if ciphertext.length() == 0 || ciphertext.length() % 16 != 0 {
    raise Malformed("ciphertext not block-aligned")
  }
  let cipher = @aes.Cipher::new(enc_key) catch {
    _ => raise Malformed("bad encryption key length")
  }
  let cbc = @mode.Cbc::new(cipher, iv) catch {
    _ => raise Malformed("bad iv length")
  }
  let padded = cbc.decrypt(ciphertext)
  @mode.unpad(16, padded) catch {
    _ => raise BadPadding
  }
}

///| Decrypt a type 2 EncString. `enc_key`/`mac_key` are the 32-byte halves

///| of the governing key set (account keys, or the item's own key — the

///| selection happens in the vault layer, not here). If a MAC is present it

///|
/// is verified (constant-time comparison) before any decryption happens.
pub fn EncString::decrypt_symmetric(
  self : EncString,
  enc_key : Bytes,
  mac_key : Bytes,
) -> Bytes raise EncStringError {
  match self {
    Symmetric({ iv, ciphertext, mac, }) => {
      if mac is Some(m) {
        let expected = mac_iv_ct(mac_key, iv, ciphertext)
        // @spec.eq reads both inputs to the end: constant-time comparison.
        if !@spec.eq(expected, m) {
          raise InvalidMac
        }
      }
      cbc_decrypt(enc_key, iv, ciphertext)
    }
    Asymmetric(_) =>
      raise Malformed("asymmetric cipherstring, expected symmetric")
  }
}

///| Encrypt into a type 2 EncString (PKCS#7 + AES-256-CBC + HMAC-SHA256).

///| The IV is a parameter: tests pass a fixed one, production passes

///|
/// `random_iv()`. Mirrors rbw `encrypt_symmetric`.
pub fn encrypt_symmetric(
  enc_key : Bytes,
  mac_key : Bytes,
  iv : Bytes,
  plaintext : Bytes,
) -> EncString raise EncStringError {
  let cipher = @aes.Cipher::new(enc_key) catch {
    _ => raise Malformed("bad encryption key length")
  }
  let cbc = @mode.Cbc::new(cipher, iv) catch {
    _ => raise Malformed("bad iv length")
  }
  let padded = @mode.pad(16, plaintext)
  let ciphertext = cbc.encrypt(padded)
  let mac = mac_iv_ct(mac_key, iv, ciphertext)
  Symmetric({ iv, ciphertext, mac: Some(mac), })
}

///|
/// A fresh 16-byte IV from the platform source.
pub fn random_iv() -> Bytes raise @moonseed.Unavailable {
  @moonseed.bytes(16, @system.source)
}

///| Decrypt a type 4/6 EncString with an organization private key.

///| `private_key_pkcs8_der` is the PKCS#8 DER of the RSA private key.

///| In Bitwarden the profile's privateKey field (itself a symmetric

///| EncString) decrypts to a PKCS#7-padded blob; that unpadding belongs to

///|
/// the vault key-hierarchy layer, not here.
pub fn EncString::decrypt_asymmetric(
  self : EncString,
  private_key_pkcs8_der : Bytes,
) -> Bytes raise EncStringError {
  match self {
    Asymmetric({ ciphertext, }) => {
      let inner = @key.parse_pkcs8(private_key_pkcs8_der) catch {
        _ => raise Malformed("bad pkcs8")
      }
      let rsa = @key.parse_rsa_private(inner) catch {
        _ => raise Malformed("bad rsa private key")
      }
      // OAEP-SHA1 is Bitwarden's choice (rbw: rsa::Oaep::new::<sha1::Sha1>),
      // and mooncrypt's decrypt defaults to it.
      let key = @rsa.PrivateKey::new(
        rsa.modulus.to_octets(),
        rsa.public_exponent.to_octets(),
        rsa.private_exponent.to_octets(),
      ) catch {
        _ => raise Malformed("bad rsa components")
      }
      key.decrypt(ciphertext) catch {
        _ => raise Malformed("rsa decrypt failed")
      }
    }
    Symmetric(_) =>
      raise Malformed("symmetric cipherstring, expected asymmetric")
  }
}
