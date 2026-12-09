///|
pub suberror UdsError {
  OsError(Int32)
  BadPath
}

///|
fn check_errno(err : FixedArray[Byte]) -> Unit raise UdsError {
  let code = err[0].to_uint() |
    (err[1].to_uint() << 8) |
    (err[2].to_uint() << 16) |
    (err[3].to_uint() << 24)
  if code != 0 {
    raise OsError(code.reinterpret_as_int())
  }
}

///|
#borrow(path, err, binding)
extern "C" fn ffi_listen(
  path : Bytes,
  path_len : Int32,
  err : FixedArray[Byte],
  binding : FixedArray[Byte],
) -> @types.Fd = "mbw_uds_listen"

///|
#borrow(listener, err)
extern "C" fn ffi_accept(
  listener : @types.Fd,
  err : FixedArray[Byte],
) -> @types.Fd = "mbw_uds_accept5"

///|
#borrow(path, err)
extern "C" fn ffi_connect(
  path : Bytes,
  path_len : Int32,
  err : FixedArray[Byte],
) -> @types.Fd = "mbw_uds_connect"

///|
#borrow(fd)
extern "C" fn ffi_close(fd : @types.Fd) -> Int32 = "mbw_uds_close"

///|
#borrow(listener, path, binding)
extern "C" fn ffi_close_listener(
  listener : @types.Fd,
  path : Bytes,
  path_len : Int32,
  binding : FixedArray[Byte],
) -> Int32 = "mbw_uds_close_listener"

///|
pub struct UdsServer {
  priv mut listener : @types.Fd?
  priv path : Bytes
  priv binding : FixedArray[Byte]
}

///|
fn path_bytes(path : String) -> Bytes raise UdsError {
  let p = @utf8.encode(path)
  if p.length() == 0 || p.length() >= 104 {
    raise BadPath
  }
  p
}

///|
pub fn UdsServer::listen(path : String) -> UdsServer raise UdsError {
  let path = path_bytes(path)
  let err = FixedArray::make(4, b'\x00')
  let binding = FixedArray::make(24, b'\x00')
  let listener = ffi_listen(path, path.length(), err, binding)
  check_errno(err)
  { listener: Some(listener), path, binding, }
}

///|
pub fn UdsServer::try_accept(self : UdsServer) -> @types.Fd? raise UdsError {
  guard self.listener is Some(listener) else { raise OsError(-1) }
  let err = FixedArray::make(8, b'\x00')
  let fd = ffi_accept(listener, err)
  check_errno(err)
  if err[4] == 0 {
    Some(fd)
  } else {
    None
  }
}

///|
pub async fn UdsServer::serve(
  self : UdsServer,
  interval_ms : Int32,
  handle : async (@types.Fd) -> Unit,
) -> Unit {
  @async.with_task_group(group => {
    while true {
      match self.try_accept() {
        Some(conn) =>
          group.spawn_bg(no_wait=true, allow_failure=true, () => handle(conn))
        None => @async.sleep(interval_ms)
      }
    }
  }) catch {
    _ => ()
  }
}

///|
pub async fn uds_connect(path : String) -> @raw_fd.RawFdStream raise UdsError {
  let path = path_bytes(path)
  let err = FixedArray::make(4, b'\x00')
  let fd = ffi_connect(path, path.length(), err)
  check_errno(err)
  @raw_fd.RawFdStream::RawFdStream(fd) catch {
    _ => {
      ignore(ffi_close(fd))
      raise OsError(-1)
    }
  }
}

///|
pub fn UdsServer::close(self : UdsServer) -> Unit {
  if self.listener is Some(listener) {
    self.listener = None
    ignore(
      ffi_close_listener(listener, self.path, self.path.length(), self.binding),
    )
  }
}
