///|
async test "cache publication is private and never follows or replaces an unsafe enrollment" {
  let dir = "/tmp/mbw-storage-" +
    @hex.encode(@moonseed.bytes(16, @system.source))
  @fs.mkdir(dir, permission=0o700)
  defer @fs.remove(dir, recursive=true)
  let name = dir + "/control.sock.touchid"
  let path = @utf8.encode(name)
  let stage = name + ".stage"
  fn change(value : Bytes, mode : Int32) -> Bool {
    cache_change(path, path.length(), value, value.length(), mode) == 1
  }
  fn read() -> Bytes {
    cache_read(path, path.length())
  }
  let unrelated = [
    dir + "/other.sock.touchid.stage",
    stage + ".old",
    dir + "/.cache-0123456789abcdef01234567",
  ]
  for file in unrelated {
    @fs.write_text(file, "keep", permission=0o600)
  }
  @fs.write_text(stage, "", permission=0o600)
  assert_eq(read(), b"")
  assert_false(@fs.exists(stage))
  @fs.write_text(stage, "partial", permission=0o600)
  assert_true(change(b"first", 0))
  assert_false(@fs.exists(stage))
  assert_false(change(b"overwrite", 0))
  assert_eq(read(), b"first")
  @fs.write_text(stage, "partial", permission=0o600)
  assert_eq(read(), b"first")
  assert_false(@fs.exists(stage))
  assert_true(change(b"next", 1))
  assert_eq(read(), b"next")
  @fs.chmod(name, 0o644)
  assert_eq(read(), b"\x00")
  assert_false(change(b"data", 1))
  @fs.chmod(name, 0o600)
  @fs.write_text(stage, "unsafe", permission=0o600)
  // Set the unsafe mode after creation so a restrictive umask cannot mask it.
  @fs.chmod(stage, 0o644)
  assert_false(change(b"", 2))
  assert_eq(@fs.read_text(stage), "unsafe")
  @fs.chmod(stage, 0o600)
  assert_true(change(b"", 2))
  assert_false(@fs.exists(stage))
  for file in unrelated {
    assert_eq(@fs.read_text(file), "keep")
  }
  let other = dir + "/other"
  @fs.write_text(other, "sentinel", permission=0o600)
  @fs.symlink(target=other, stage)
  assert_eq(read(), b"\x00")
  assert_false(change(b"data", 0))
  assert_eq(@fs.read_text(stage), "sentinel")
  @fs.remove(stage)
  @fs.symlink(target=other, name)
  assert_eq(read(), b"\x00")
  assert_false(change(b"data", 1))
  assert_false(change(b"", 2))
  assert_eq(@fs.read_text(other), "sentinel")
}
