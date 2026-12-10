///|
test "generated container matches ssh-keygen byte for byte" {
  // Reuse the checkint and seed of the independent ssh-keygen test fixture.
  let (key, comment) = parse_openssh_private_with_comment(ED25519_PRIVATE)
  guard key is Ed25519(seed, _) else { fail("bad fixture") }
  let point = @ed25519.PrivateKey::new(seed).public().bytes()
  let pem = openssh_ed25519(
    seed,
    point,
    b"\xee\xf2\xae\x84",
    @utf8.encode(comment),
  )
  assert_true(pem == @utf8.encode(ED25519_PRIVATE + "\n"))
}
