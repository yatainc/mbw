///| ssh-agent protocol codec tests. Handcrafted frames (draft-miller-ssh-agent

///|
/// layouts) plus roundtrips.
fn unhex(s : String) -> Bytes {
  @hex.decode(s) catch {
    _ => abort("malformed fixture hex")
  }
}

///|
test "parse_request: REQUEST_IDENTITIES (empty payload)" {
  let req = parse_request(b"\x0b")
  assert_eq(req is RequestIdentities, true)
}

///|
test "parse_request: SIGN_REQUEST with key, data and flags" {
  // type 13 + string("key") + string("data") + u32(6 = SHA2_256|SHA2_512)
  let w = @wire.WireBuf::new()
  w.write_byte(13)
  w.write_string(b"key-blob")
  w.write_string(b"data-to-sign")
  w.write_u32(6U)
  let frame_body = w.bytes()
  match parse_request(frame_body) {
    SignRequest(key_blob, data, flags) => {
      assert_eq(key_blob, b"key-blob")
      assert_eq(data, b"data-to-sign")
      assert_eq(flags, 6U)
    }
    _ => fail("expected SignRequest")
  }
}

///|
test "parse_request: unknown type is an error" {
  let outcome : String = try {
    let _ = parse_request(b"\x1d")
    "ok"
  } catch {
    UnknownType(0x1D) => "unknown"
    _ => "other"
  }
  assert_eq(outcome, "unknown")
}

///|
test "encode_response: FAILURE frame is length 1, type 5" {
  let frame = encode_response(Failure)
  assert_eq(@hex.encode(frame), "0000000105")
}

///|
test "encode/read_frame: IDENTITIES_ANSWER roundtrip" {
  let resp = IdentitiesAnswer([
    (b"blob-1", "comment one"),
    (b"blob-2", "comment two"),
  ])
  let frame = encode_response(resp)
  // read it back
  let (body, next) = read_frame(frame, 0).unwrap()
  assert_eq(next, frame.length())
  assert_eq(body[0], IDENTITIES_ANSWER)
  let r = @wire.Reader::of(body, pos=1)
  let n = r.read_u32().reinterpret_as_int()
  assert_eq(n, 2)
  assert_eq(r.read_string(), b"blob-1")
  assert_eq(r.read_string(), @utf8.encode("comment one"))
  assert_eq(r.read_string(), b"blob-2")
  assert_eq(r.read_string(), @utf8.encode("comment two"))
  assert_eq(r.remaining(), 0)
}

///|
test "encode_response: SIGN_RESPONSE wraps the signature blob" {
  let sig = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x40AAAA"
  let frame = encode_response(SignResponse(sig))
  let (body, _) = read_frame(frame, 0).unwrap()
  let r = @wire.Reader::of(body, pos=1)
  assert_eq(r.read_string(), sig)
  assert_eq(r.remaining(), 0)
}

///|
test "read_frame: incomplete frame returns None (come back later)" {
  // declares 16-byte body, only 3 present
  let data = unhex("00000010010b0000")
  assert_eq(read_frame(data, 0) is None, true)
  // exact frame parses
  let exact = unhex("000000010b")
  let (body, next) = read_frame(exact, 0).unwrap()
  assert_eq(body, b"\x0b")
  assert_eq(next, exact.length())
  // two back-to-back frames
  let two = unhex("000000010b") + unhex("0000000114")
  let (b1, n1) = read_frame(two, 0).unwrap()
  assert_eq(b1, b"\x0b")
  let (b2, n2) = read_frame(two, n1).unwrap()
  assert_eq(b2, unhex("14"))
  assert_eq(n2, two.length())
}

///|
test "read_frame: zero-length body is invalid" {
  let data = unhex("00000000")
  assert_eq(read_frame(data, 0) is None, true)
}
