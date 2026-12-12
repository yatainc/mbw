///|
/// Errors in a vault item's TOTP field, not an account login challenge.
pub suberror TotpError {
  /// Invalid base32 character in the secret.
  BadBase32(String)
}

///|
/// Accept RFC 4648 symbols with or without padding and line breaks.
pub fn base32_decode(s : String) -> Bytes raise TotpError {
  let out : Array[Byte] = []
  let mut bits = 0
  let mut count = 0
  for c in s {
    let symbol = c.to_ascii_uppercase()
    let value = match symbol {
      'A'..<='Z' => symbol.to_int() - 'A'.to_int()
      '2'..<='7' => symbol.to_int() - '2'.to_int() + 26
      '=' | ' ' | '\n' | '\r' => continue
      _ => raise BadBase32("invalid base32 character")
    }
    bits = (bits << 5) | value
    count += 5
    if count >= 8 {
      count -= 8
      out.push(((bits >> count) & 0xff).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
/// HOTP (RFC 4226): HMAC-SHA1 + dynamic truncation + mod 10^digits.
pub fn hotp(secret : Bytes, counter : UInt64, digits : Int32) -> String {
  let mac = @hmac.mac(secret, counter.to_be_bytes(), fn() -> &@spec.Hash {
    @sha1.Hasher::new()
  })
  // dynamic truncation (RFC 4226 §5.3)
  let offset = (mac[mac.length() - 1] & 0x0F).to_int()
  let binary = ((mac[offset].to_int() & 0x7F) << 24) |
    ((mac[offset + 1].to_int() & 0xFF) << 16) |
    ((mac[offset + 2].to_int() & 0xFF) << 8) |
    (mac[offset + 3].to_int() & 0xFF)
  // compute 10^digits
  let mut modulus = 1
  for _ in 0..<digits {
    modulus *= 10
  }
  let code = binary % modulus
  // zero-pad to digits
  code.to_string().pad_start(digits, '0')
}

///|
/// Default TOTP (RFC 6238): six digits, 30-second period.
pub fn totp(secret : Bytes, unix_time : UInt64) -> String {
  totp_with_period(secret, unix_time, 30UL)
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
  let (encoded, digits, period) = if value.has_prefix("otpauth://") {
    let url = @selurl.Url::decode(value, syntax=Whatwg) catch {
      _ => raise BadBase32("invalid otpauth URI")
    }
    let query = url.params() catch {
      _ => raise BadBase32("invalid otpauth query")
    }
    // Never substitute a SHA1 time-based code for a different scheme.
    guard url.host == Some("totp") &&
      query.get("algorithm").unwrap_or("SHA1").to_upper() == "SHA1" else {
      raise BadBase32("unsupported OTP type or algorithm")
    }
    let digits = @string.parse_int(query.get("digits").unwrap_or("6")) catch {
      _ => raise BadBase32("invalid digits")
    }
    let period = @string.parse_uint64(query.get("period").unwrap_or("30")) catch {
      _ => raise BadBase32("invalid period")
    }
    guard digits > 0 && digits <= 9 && period > 0UL else {
      raise BadBase32("invalid TOTP parameters")
    }
    (query.get("secret").unwrap_or(""), digits, period)
  } else {
    (value, 6, 30UL)
  }
  let secret = base32_decode(encoded)
  guard !secret.is_empty() else { raise BadBase32("empty TOTP secret") }
  { secret, digits, period, }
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
test "parse_totp_field: URI-encoded padding, label and query" {
  let params = parse_totp_field(
    "otpauth://totp/Example%3Aalice?issuer=Example&secret=MY%3D%3D%3D%3D%3D%3D&algorithm=SHA1&digits=8&period=60",
  )
  assert_eq(params.secret, b"f")
  assert_eq(params.digits, 8)
  assert_eq(params.period, 60UL)
}

///|
test "parse_totp_field: do not produce plausible codes for blank or unsupported entries" {
  for
    input in [
      "", "   ", "otpauth://totp/x?secret=", "otpauth://hotp/x?secret=MY&counter=1",
      "otpauth://totp/x?secret=MY&algorithm=SHA256", "otpauth://totp/x?secret=MY&period=0",
    ] {
    assert_true((Some(parse_totp_field(input)) catch { _ => None }) is None)
  }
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
test "base32: RFC 4648 mixed-case, numeric range and invalid digits" {
  assert_eq(base32_decode("mZXw6YTBoI======"), b"foobar")
  assert_eq(base32_decode("77777777"), Bytes::make(5, 0xff))
  for invalid in ["0", "1", "8", "9"] {
    assert_true(
      (Some(base32_decode(invalid)) catch { BadBase32(_) => None }) is None,
    )
  }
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
