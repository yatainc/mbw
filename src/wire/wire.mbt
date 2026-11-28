///| SSH wire helpers (RFC 4251 §5) for the ssh-agent protocol

///| (draft-miller-ssh-agent). All integers are big-endian u32; strings, key

///| blobs and signatures are length-prefixed byte sequences.

///|

///| M0 slice: read side only. The write side (WireBuf) lands with the

///| agent-protocol encoder in M2.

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
test "read_u32: max value" {
  let data : FixedArray[Byte] = FixedArray::make(4, b'\xFF')
  let (v, ok) = read_u32(data, 0)
  assert_eq(ok, true)
  assert_eq(v, 0xFFFFFFFFU)
}

///|
test "read_string: full roundtrip layout" {
  // "ssh-ed25519" (11 bytes) length-prefixed: 00 00 00 0B + body
  let body : FixedArray[Byte] = FixedArray::make(11, b'\x00')
  body[0] = b's'
  body[1] = b's'
  body[2] = b'h'
  body[3] = b'-'
  body[4] = b'e'
  body[5] = b'd'
  body[6] = b'2'
  body[7] = b'5'
  body[8] = b'5'
  body[9] = b'1'
  body[10] = b'9'
  let data : FixedArray[Byte] = FixedArray::make(15, b'\x00')
  data[3] = b'\x0B'
  for i = 0; i < 11; i = i + 1 {
    data[4 + i] = body[i]
  }
  let (s, next) = read_string(data, 0).unwrap()
  assert_eq(s.length(), 11)
  assert_eq(next, 15)
  assert_eq(s[0], b's')
  assert_eq(s[10], b'9')
}

///|
test "read_string: truncated body is rejected" {
  let data : FixedArray[Byte] = FixedArray::make(4, b'\x00')
  data[3] = b'\x20' // claims 32 bytes, none present
  assert_eq(read_string(data, 0) is None, true)
}

///|
test "read_string: adjacent strings walk offsets" {
  // two back-to-back 1-byte strings
  let data : FixedArray[Byte] = FixedArray::make(10, b'\x00')
  data[3] = b'\x01'
  data[4] = b'A'
  data[8] = b'\x01'
  data[9] = b'B'
  let (s1, next) = read_string(data, 0).unwrap()
  assert_eq(s1[0], b'A')
  assert_eq(next, 5)
  let (s2, next2) = read_string(data, next).unwrap()
  assert_eq(s2[0], b'B')
  assert_eq(next2, 10)
}
