///| SSH wire helpers (RFC 4251 §5) for the ssh-agent protocol

///| (draft-miller-ssh-agent). All integers are big-endian u32; strings, key

///| blobs and signatures are length-prefixed byte sequences; mpints are

///| minimal-magnitude with a leading 0x00 when the high bit is set.

///| Read a big-endian u32 at `offset`. Returns `(value, false)` when the

///|
/// four bytes are not available.
pub fn read_u32(data : FixedArray[Byte], offset : Int32) -> (UInt32, Bool) {
  if offset < 0 || offset + 4 > data.length() {
    return (0U, false)
  }
  let v = (data[offset].to_uint() << 24) |
    ((data[offset + 1].to_uint() << 16) & 0xFF0000U) |
    ((data[offset + 2].to_uint() << 8) & 0xFF00U) |
    (data[offset + 3].to_uint() & 0xFFU)
  (v, true)
}

///| Read a length-prefixed SSH string starting at `offset`.

///| Returns `(bytes, next_offset)` — the offset just past the string — or

///| `None` when the length prefix is truncated or the declared length runs

///|
/// past the end of the buffer (never returns a partial string).
pub fn read_string(
  data : FixedArray[Byte],
  offset : Int32,
) -> (FixedArray[Byte], Int32)? {
  if offset < 0 {
    return None
  }
  let (len, ok) = read_u32(data, offset)
  if !ok {
    return None
  }
  let len_int = len.reinterpret_as_int()
  if len_int < 0 {
    // u32 >= 2^31 would be a nonsensical string length; treat as truncated.
    return None
  }
  let body_start = offset + 4
  if body_start + len_int > data.length() {
    return None
  }
  let out : FixedArray[Byte] = FixedArray::make(len_int, b'\x00')
  for i = 0; i < len_int; i = i + 1 {
    out[i] = data[body_start + i]
  }
  Some((out, body_start + len_int))
}

///|
pub suberror WireError {
  /// A length prefix runs past the end of the buffer, or a fixed-size read
  ///| is truncated.
  Truncated
}

///|
/// Sequential reader over an SSH wire blob.
pub struct Reader {
  data : Bytes
  mut pos : Int32
}

///|
/// Start reading a wire blob from the beginning.
pub fn Reader::of(data : Bytes, pos? : Int32) -> Reader {
  { data, pos: pos.unwrap_or(0), }
}

///|
/// Bytes not yet consumed.
pub fn Reader::remaining(self : Reader) -> Int32 {
  self.data.length() - self.pos
}

///|
/// Read a big-endian u32.
pub fn Reader::read_u32(self : Reader) -> UInt32 raise WireError {
  if self.remaining() < 4 {
    raise Truncated
  }
  let v = (self.data[self.pos].to_uint() << 24) |
    ((self.data[self.pos + 1].to_uint() << 16) & 0xFF0000U) |
    ((self.data[self.pos + 2].to_uint() << 8) & 0xFF00U) |
    (self.data[self.pos + 3].to_uint() & 0xFFU)
  self.pos = self.pos + 4
  v
}

///|
/// Read a length-prefixed string.
pub fn Reader::read_string(self : Reader) -> Bytes raise WireError {
  let len = self.read_u32().reinterpret_as_int()
  if len < 0 || self.remaining() < len {
    raise Truncated
  }
  let out : Array[Byte] = []
  for i = 0; i < len; i = i + 1 {
    out.push(self.data[self.pos + i])
  }
  self.pos = self.pos + len
  Bytes::from_array(out)
}

///|
/// Read a boolean byte (any nonzero is true).
pub fn Reader::read_bool(self : Reader) -> Bool raise WireError {
  if self.remaining() < 1 {
    raise Truncated
  }
  let b = self.data[self.pos]
  self.pos = self.pos + 1
  b != b'\x00'
}

///| Read an mpint and normalize to minimal magnitude (leading 0x00 guard

///| bytes stripped; zero becomes empty). SSH key material here is always

///|
/// non-negative.
pub fn Reader::read_mpint(self : Reader) -> Bytes raise WireError {
  let raw = self.read_string()
  let mut start : Int32 = 0
  while start < raw.length() && raw[start] == b'\x00' {
    start = start + 1
  }
  if start == raw.length() {
    return b""
  }
  let out : Array[Byte] = []
  for i = start; i < raw.length(); i = i + 1 {
    out.push(raw[i])
  }
  Bytes::from_array(out)
}

///|
/// Growable encoder for SSH wire data.
pub struct WireBuf {
  data : Array[Byte]
}

///|
pub fn WireBuf::new() -> WireBuf {
  { data: [], }
}

///|
/// Bytes encoded so far.
pub fn WireBuf::bytes(self : WireBuf) -> Bytes {
  Bytes::from_array(self.data)
}

///|
pub fn WireBuf::length(self : WireBuf) -> Int32 {
  self.data.length()
}

///|
pub fn WireBuf::write_u32(self : WireBuf, v : UInt32) -> Unit {
  self.data.push(((v >> 24) & 0xFFU).to_byte())
  self.data.push(((v >> 16) & 0xFFU).to_byte())
  self.data.push(((v >> 8) & 0xFFU).to_byte())
  self.data.push((v & 0xFFU).to_byte())
}

///|
pub fn WireBuf::write_byte(self : WireBuf, b : Byte) -> Unit {
  self.data.push(b)
}

///|
pub fn WireBuf::write_string(self : WireBuf, s : Bytes) -> Unit {
  self.write_u32(s.length().reinterpret_as_uint())
  for i = 0; i < s.length(); i = i + 1 {
    self.data.push(s[i])
  }
}

///|
pub fn WireBuf::write_bool(self : WireBuf, v : Bool) -> Unit {
  self.data.push(if v { b'\x01' } else { b'\x00' })
}

///| Write an mpint in minimal-magnitude form (RFC 4251 §5): leading zero

///| bytes are stripped, a 0x00 is prepended when the high bit of the first

///|
/// remaining byte is set, zero encodes as an empty string.
pub fn WireBuf::write_mpint(self : WireBuf, magnitude : Bytes) -> Unit {
  let mut start : Int32 = 0
  while start < magnitude.length() && magnitude[start] == b'\x00' {
    start = start + 1
  }
  if start == magnitude.length() {
    self.write_string(b"")
    return
  }
  if (magnitude[start].to_uint() & 0x80U) != 0U {
    let padded : Array[Byte] = [b'\x00']
    for i = start; i < magnitude.length(); i = i + 1 {
      padded.push(magnitude[i])
    }
    self.write_string(Bytes::from_array(padded))
  } else {
    let body : Array[Byte] = []
    for i = start; i < magnitude.length(); i = i + 1 {
      body.push(magnitude[i])
    }
    self.write_string(Bytes::from_array(body))
  }
}

///|
test "read_u32: big-endian, in-bounds" {
  let data : FixedArray[Byte] = FixedArray::make(8, b'\x00')
  data[0] = b'\x01'
  data[1] = b'\x02'
  data[2] = b'\x03'
  data[3] = b'\x04'
  let (v, ok) = read_u32(data, 0)
  assert_eq(ok, true)
  assert_eq(v, 0x01020304U)
}

///|
test "read_u32: out of bounds is rejected, never wrapped" {
  let data : FixedArray[Byte] = FixedArray::make(4, b'\xFF')
  let (v, ok) = read_u32(data, 4)
  assert_eq(ok, false)
  assert_eq(v, 0U)
  let (v2, ok2) = read_u32(data, -1)
  assert_eq(ok2, false)
  assert_eq(v2, 0U)
}

///|
test "read_string: truncated body is rejected" {
  let data : FixedArray[Byte] = FixedArray::make(4, b'\x00')
  data[3] = b'\x20' // claims 32 bytes, none present
  assert_eq(read_string(data, 0) is None, true)
}

///|
test "WireBuf + Reader: string roundtrip" {
  let w = WireBuf::new()
  w.write_string(b"ssh-ed25519")
  w.write_u32(0xDEADBEEFU)
  w.write_bool(true)
  let r = Reader::of(w.bytes())
  assert_eq(r.read_string(), b"ssh-ed25519")
  assert_eq(r.read_u32(), 0xDEADBEEFU)
  assert_eq(r.read_bool(), true)
  assert_eq(r.remaining(), 0)
}

///|
test "WireBuf mpint: RFC 4251 §5 examples" {
  fn mpint_hex(m : Bytes) -> String {
    let w = WireBuf::new()
    w.write_mpint(m)
    @hex.encode(w.bytes())
  }
  // zero -> empty string
  assert_eq(mpint_hex(b""), "00000000")
  assert_eq(mpint_hex(unhex("000000")), "00000000")
  // 9
  assert_eq(mpint_hex(unhex("09")), "0000000109")
  // 8079 (0x1F9F)
  assert_eq(mpint_hex(unhex("1f9f")), "000000021f9f")
  // 3891127 (0x3B8F97)
  assert_eq(mpint_hex(unhex("3b8f97")), "000000033b8f97")
  // high bit set -> leading 0x00 (0x80)
  assert_eq(mpint_hex(unhex("80")), "000000020080")
  // leading zeros stripped (65537 = 01 00 01)
  assert_eq(mpint_hex(unhex("0000010001")), "00000003010001")
  // reader side: mpint roundtrip preserves magnitude
  let w = WireBuf::new()
  w.write_mpint(unhex("010001"))
  w.write_mpint(unhex("80"))
  let r = Reader::of(w.bytes())
  assert_eq(r.read_mpint(), unhex("010001"))
  assert_eq(r.read_mpint(), unhex("80"))
}

///|
/// Test helper: hex -> Bytes.
fn unhex(s : String) -> Bytes {
  @hex.decode(s) catch {
    _ => abort("malformed fixture hex")
  }
}
