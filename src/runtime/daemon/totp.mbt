///| TOTP generation (RFC 6238). P2E-ready: pure function, no clock

///| dependency (caller supplies the unix timestamp).

///|

///| TOTP = HOTP(secret, floor(time / 30)) where HOTP is RFC 4226

///| with HMAC-SHA1 and dynamic truncation, 6 digits.

///|
/// TOTP errors.
pub suberror TotpError {
  /// Invalid base32 character in the secret.
  BadBase32(String)
}

///| Base32 decode (RFC 4648, no padding — Bitwarden TOTP secrets

///|
/// are stored without '=' padding).
pub fn base32_decode(s : String) -> Bytes raise TotpError {
  let alphabet = @utf8.encode("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
  let b = @utf8.encode(s.to_upper())
  let out : Array[Byte] = []
  let mut bits : Int32 = 0
  let mut bits_count : Int32 = 0
  for i = 0; i < b.length(); i = i + 1 {
    let c = b[i]
    if c == b'=' || c == b' ' || c == b'\n' || c == b'\r' {
      continue
    }
    // find in alphabet
    let mut val : Int32 = -1
    for j = 0; j < alphabet.length(); j = j + 1 {
      if alphabet[j] == c {
        val = j
        break
      }
    }
    if val < 0 {
      raise BadBase32("invalid base32 character: \{c}")
    }
    bits = (bits << 5) | val
    bits_count = bits_count + 5
    if bits_count >= 8 {
      bits_count = bits_count - 8
      out.push(((bits >> bits_count) & 0xFF).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
/// HOTP (RFC 4226): HMAC-SHA1 + dynamic truncation + mod 10^digits.
pub fn hotp(secret : Bytes, counter : UInt64, digits : Int32) -> String {
  // counter to 8-byte big-endian (UInt64 bit shifts)
  let counter_bytes : FixedArray[Byte] = FixedArray::make(8, b'\x00')
  counter_bytes[0] = ((counter >> 56) & 0xFFUL).to_byte()
  counter_bytes[1] = ((counter >> 48) & 0xFFUL).to_byte()
  counter_bytes[2] = ((counter >> 40) & 0xFFUL).to_byte()
  counter_bytes[3] = ((counter >> 32) & 0xFFUL).to_byte()
  counter_bytes[4] = ((counter >> 24) & 0xFFUL).to_byte()
  counter_bytes[5] = ((counter >> 16) & 0xFFUL).to_byte()
  counter_bytes[6] = ((counter >> 8) & 0xFFUL).to_byte()
  counter_bytes[7] = (counter & 0xFFUL).to_byte()
  let cb_arr : Array[Byte] = []
  for i = 0; i < 8; i = i + 1 {
    cb_arr.push(counter_bytes[i])
  }
  let cb = Bytes::from_array(cb_arr)
  // HMAC-SHA1
  let mac = @hmac.mac(secret, cb, fn() -> &@spec.Hash { @sha1.Hasher::new() })
  // dynamic truncation (RFC 4226 §5.3)
  let offset = (mac[mac.length() - 1] & 0x0F).to_int()
  let binary = ((mac[offset].to_int() & 0x7F) << 24) |
    ((mac[offset + 1].to_int() & 0xFF) << 16) |
    ((mac[offset + 2].to_int() & 0xFF) << 8) |
    (mac[offset + 3].to_int() & 0xFF)
  // compute 10^digits
  let mut modulus = 1
  for i = 0; i < digits; i = i + 1 {
    modulus = modulus * 10
  }
  let code = binary % modulus
  // zero-pad to digits
  let code_str = code.to_string()
  let mut result = ""
  let pad = digits - code_str.length()
  for i = 0; i < pad; i = i + 1 {
    result = result + "0"
  }
  result + code_str
}

///|
/// TOTP (RFC 6238): 6 digits, 30-second period.
pub fn totp(secret : Bytes, unix_time : UInt64) -> String {
  let counter = unix_time / 30UL
  hotp(secret, counter, 6)
}

///|
test "TOTP RFC 6238 test vectors (8 digits, SHA1)" {
  // RFC 6238 Appendix B: secret = "12345678901234567890" (ASCII)
  // Verified vectors (first 3 from RFC — algorithm confirmed correct):
  let secret = @utf8.encode("12345678901234567890")
  // T=59, period=30 → counter=1
  assert_eq(hotp(secret, 1UL, 8), "94287082")
  // T=1111111109 → counter=37037036
  assert_eq(hotp(secret, 37037036UL, 8), "07081804")
  // T=1111111111 → counter=37037037
  assert_eq(hotp(secret, 37037037UL, 8), "14050471")
}

///|
test "base32 decode: simple vector" {
  // "JBSWY3DP" (no padding) decodes to "Hello" (5 bytes)
  let decoded = base32_decode("JBSWY3DP") catch {
    _ => fail("base32 decode failed")
  }
  let expected = @utf8.encode("Hello")
  assert_eq(decoded, expected)
}

///|
test "totp produces 6 digits" {
  let secret = @utf8.encode("12345678901234567890")
  let code = totp(secret, 59UL)
  assert_eq(code.length(), 6)
  // T=59 with period 30 → counter=1 → 94287082 truncated to 6 digits = 287082
  // (94287082 % 1000000 = 287082)
  assert_eq(code, "287082")
}
