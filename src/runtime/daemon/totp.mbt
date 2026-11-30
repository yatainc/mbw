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
  // L-R3-3: use stdlib UInt64::to_be_bytes instead of manual encoding
  let cb = counter.to_be_bytes()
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

///| H-R3-3: Parse login.totp field — raw base32 secret or full

///| otpauth://totp/...?secret=...&digits=...&period=... URI.

///|
/// Mirrors rbw's parse_totp_secret (steam:// not supported — P2E).
pub struct TotpParams {
  secret : Bytes
  digits : Int32
  period : UInt64
}

///|
pub fn parse_totp_field(value : String) -> TotpParams raise TotpError {
  let b = @utf8.encode(value)
  // check for otpauth:// prefix
  if b.length() >= 10 &&
    b[0] == b'o' &&
    b[1] == b't' &&
    b[2] == b'p' &&
    b[3] == b'a' &&
    b[4] == b'u' &&
    b[5] == b't' &&
    b[6] == b'h' &&
    b[7] == b':' &&
    b[8] == b'/' &&
    b[9] == b'/' {
    // parse query parameters
    let mut secret : String? = None
    let mut digits : Int32 = 6
    let mut period : UInt64 = 30UL
    // find '?' and split on '&'
    let query_start = {
      let mut q = -1
      for i = 0; i < b.length(); i = i + 1 {
        if b[i] == b'?' {
          q = i + 1
          break
        }
      }
      q
    }
    if query_start < 0 {
      raise BadBase32("otpauth url without query")
    }
    // parse key=value pairs
    let mut i = query_start
    while i < b.length() {
      // find '='
      let mut eq = -1
      for j = i; j < b.length(); j = j + 1 {
        if b[j] == b'=' {
          eq = j
          break
        }
      }
      if eq < 0 {
        break // no more pairs
      }
      // find '&' or end
      let mut amp = b.length()
      for j = eq + 1; j < b.length(); j = j + 1 {
        if b[j] == b'&' {
          amp = j
          break
        }
      }
      let key : String = @utf8.decode(b[i:eq]) catch { _ => "" }
      let val : String = @utf8.decode(b[eq + 1:amp]) catch { _ => "" }
      if key == "secret" {
        secret = Some(val)
      } else if key == "digits" {
        // manual int parse
        let vb = @utf8.encode(val)
        let mut d = 0
        for j = 0; j < vb.length(); j = j + 1 {
          if vb[j] >= b'0' && vb[j] <= b'9' {
            d = d * 10 + (vb[j] - b'0').to_int()
          }
        }
        if d > 0 && d <= 9 {
          digits = d
        }
      } else if key == "period" {
        // manual uint64 parse
        let pb = @utf8.encode(val)
        let mut p : UInt64 = 0UL
        for j = 0; j < pb.length(); j = j + 1 {
          if pb[j] >= b'0' && pb[j] <= b'9' {
            p = p * 10UL + (pb[j] - b'0').to_uint64()
          }
        }
        if p > 0UL {
          period = p
        }
      }
      i = amp + 1
    }
    let s = match secret {
      Some(s) => s
      None => raise BadBase32("otpauth url without secret")
    }
    { secret: base32_decode(s), digits, period, }
  } else {
    // raw base32 secret
    { secret: base32_decode(value), digits: 6, period: 30UL, }
  }
}

///|
/// TOTP with configurable period (H-R3-3: otpauth period parameter).
pub fn totp_with_period(
  secret : Bytes,
  unix_time : UInt64,
  period : UInt64,
  digits~ : Int32 = 6,
) -> String {
  let counter = unix_time / period
  hotp(secret, counter, digits)
}

///|
test "parse_totp_field: raw base32" {
  let params = parse_totp_field("JBSWY3DP") catch { _ => fail("parse failed") }
  assert_eq(params.digits, 6)
  assert_eq(params.period, 30UL)
  assert_eq(params.secret, @utf8.encode("Hello"))
}

///|
test "parse_totp_field: otpauth URI" {
  let uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DP&digits=8&period=60"
  let params = parse_totp_field(uri) catch { _ => fail("parse failed") }
  assert_eq(params.digits, 8)
  assert_eq(params.period, 60UL)
  assert_eq(params.secret, @utf8.encode("Hello"))
}

///|
test "parse_totp_field: otpauth without secret" {
  let result : Bool = try {
    let _ = parse_totp_field("otpauth://totp/x?digits=6")
    true
  } catch {
    BadBase32(_) => false
  }
  assert_eq(result, false) // should raise
}

///|
test "base32 lowercase input" {
  let decoded = base32_decode("jbswy3dp") catch { _ => fail("decode failed") }
  assert_eq(decoded, @utf8.encode("Hello"))
}

///|
test "base32 with padding and whitespace" {
  let decoded = base32_decode("JBSW Y3DP====") catch {
    _ => fail("decode failed")
  }
  assert_eq(decoded, @utf8.encode("Hello"))
}

///|
test "base32 empty string" {
  let decoded = base32_decode("") catch { _ => fail("decode failed") }
  assert_eq(decoded, b"")
}

///|
test "totp period boundary" {
  let secret = @utf8.encode("12345678901234567890")
  // T=0 → counter=0
  assert_eq(totp(secret, 0UL), "755224")
  // T=29 → still counter=0
  assert_eq(totp(secret, 29UL), "755224")
  // T=30 → counter=1
  assert_eq(totp(secret, 30UL), "287082")
  // T=59 → still counter=1
  assert_eq(totp(secret, 59UL), "287082")
}
