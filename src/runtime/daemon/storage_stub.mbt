///|
/// Enrollment requires native, owner-checked durable storage.
fn cache_read(_path : Bytes, _n : Int32) -> Bytes {
  b"\x00"
}

///|
fn cache_change(
  _path : Bytes,
  _n : Int32,
  _data : Bytes,
  _size : Int32,
  _mode : Int32,
) -> Int32 {
  0
}
