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
  /// `2.<b64(iv)>|<b64(ct)>|<b64(mac)>` — mac optional (2 or 3 parts).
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

///| Split `b[from:to]` on an ASCII separator into (start, end) ranges.

///|
/// The separator is a byte; inputs here are base64 text, so ASCII-only.
fn split_ranges(
  b : Bytes,
  from : Int32,
  to : Int32,
  sep : Byte,
) -> Array[(Int32, Int32)] {
  let ranges : Array[(Int32, Int32)] = []
  let mut start : Int32 = from
  for i = from; i < to; i = i + 1 {
    if b[i] == sep {
      ranges.push((start, i))
      start = i + 1
    }
  }
  ranges.push((start, to))
  ranges
}

///|
/// Range of `b` as a String (base64 text is ASCII).
fn part_str(b : Bytes, range : (Int32, Int32)) -> String raise EncStringError {
  let (lo, hi) = range
  @utf8.decode(b[lo:hi]) catch {
    _ => raise Malformed("non-ascii part")
  }
}

///|
/// Range of `b` decoded from base64.
fn part_b64(b : Bytes, range : (Int32, Int32)) -> Bytes raise EncStringError {
  let s = part_str(b, range)
  @base64.decode(s) catch {
    _ => raise Malformed("bad base64")
  }
}

///|
/// Parse a wire-format EncString.
pub fn EncString::parse(s : String) -> EncString raise EncStringError {
  let b = @utf8.encode(s)
  let top = split_ranges(b, 0, b.length(), b'.')
  if top.length() != 2 {
    raise Malformed("expected <type>.<contents>")
  }
  let (t_lo, t_hi) = top[0]
  if t_hi - t_lo != 1 {
    raise Malformed("type must be a single digit")
  }
  let ty = b[t_lo].to_int() - b'0'.to_int()
  let (c_lo, c_hi) = top[1]
  match ty {
    2 => {
      let sub = split_ranges(b, c_lo, c_hi, b'|')
      // H4 fix: MAC is mandatory — a 2-part type 2 string (no MAC)
      // enables padding-oracle attacks via a malicious server.
      if sub.length() != 3 {
        raise Malformed(
          "type 2 must have exactly 3 parts (iv|ct|mac), got \{sub.length()}",
        )
      }
      let iv = part_b64(b, sub[0])
      let ciphertext = part_b64(b, sub[1])
      let mac = if sub.length() > 2 { Some(part_b64(b, sub[2])) } else { None }
      Symmetric({ iv, ciphertext, mac, })
    }
    4 | 6 => {
      // 4 and 6 differ only by the HMAC256 signature appended at the end;
      // rbw takes the first part and ignores the rest, and so do we.
      let first = split_ranges(b, c_lo, c_hi, b'|')[0]
      let ciphertext = part_b64(b, first)
      Asymmetric({ ciphertext, })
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
