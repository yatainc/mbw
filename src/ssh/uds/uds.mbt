///| Unix-domain-socket transport for the ssh-agent server (P1.6).

///|

///| Design:

///| - listen/accept/connect via a small C stub; descriptors come back as

///|   nonblocking + cloexec `@types.Fd`s

///| - the stub fchmod()s the listener to 0600 (C1 fix — the ONLY access

///|   control since there is no peer identification)

///| - the stub handles EAGAIN/EWOULDBLOCK and transient errors internally,

///|   returning err_out=0 + fd=-1 for "idle" (H5 fix — no platform-specific

///|   errno values in MoonBit)

///| - connection handling is fully event-driven: accepted fds are wrapped

///|   in `RawFdStream` (H1 fix: handler tasks are spawned in a single

///|   long-lived task group, so concurrent clients work)

///| - accept readiness uses a poll interval (the core/async wait_read is

///|   module-internal). Swap for real integration when moonbitlang/async

///|
///   #652 (UDS support) lands
pub suberror UdsError {
  /// A socket syscall failed (errno attached).
  OsError(Int32)
  /// The path is empty or too long for sockaddr_un.
  BadPath
}

///| Read the errno the stub wrote into its 4-byte out buffer.

///| The stub memcpy's a native int32, so this is a little-endian read on

///|
/// the platforms we target (swap if a big-endian target ever matters).
fn errno_of(err_out : FixedArray[Byte]) -> Int32 {
  let v = err_out[0].to_uint() |
    ((err_out[1].to_uint() << 8) & 0xFF00U) |
    ((err_out[2].to_uint() << 16) & 0xFF0000U) |
    ((err_out[3].to_uint() << 24) & 0xFF000000U)
  v.reinterpret_as_int()
}

///|
#borrow(path, err_out)
extern "C" fn ffi_listen(
  path : Bytes,
  path_len : Int32,
  err_out : FixedArray[Byte],
) -> @types.Fd = "mbw_uds_listen"

///|
#borrow(listener, err_out)
extern "C" fn ffi_accept5(
  listener : @types.Fd,
  err_out : FixedArray[Byte],
) -> @types.Fd = "mbw_uds_accept5"

///|
#borrow(path, err_out)
extern "C" fn ffi_connect(
  path : Bytes,
  path_len : Int32,
  err_out : FixedArray[Byte],
) -> @types.Fd = "mbw_uds_connect"

///|
#borrow(fd)
extern "C" fn ffi_close(fd : @types.Fd) -> Int32 = "mbw_uds_close"

///|
#borrow(path, err_out)
extern "C" fn ffi_unlink(
  path : Bytes,
  path_len : Int32,
  err_out : FixedArray[Byte],
) -> Int32 = "mbw_uds_unlink"

///|
/// A listening UDS server.
pub struct UdsServer {
  listener : @types.Fd
  path : String
}

///| Bind and listen on `path` (removes a stale socket if and only if it

///| is a socket; refuses to delete regular files). The socket is

///|
/// fchmod'd to 0600.
pub fn UdsServer::listen(path : String) -> UdsServer raise UdsError {
  if path.length() == 0 || path.length() >= 104 {
    raise BadPath
  }
  let err_out : FixedArray[Byte] = FixedArray::make(4, b'\x00')
  let p = @utf8.encode(path)
  let fd = ffi_listen(p, p.length(), err_out)
  check(fd, err_out, "listen")
  { listener: fd, path, }
}

///| Try to accept one connection (nonblocking): `None` when nothing is

///| pending or the error is transient (EMFILE, EINTR, etc. — the poll

///|
/// loop will retry).
pub fn UdsServer::try_accept(self : UdsServer) -> @types.Fd? raise UdsError {
  // The C stub signals "idle" (EAGAIN / transient) by returning fd -1
  // with errno = 0. A valid fd has errno = 0 and fd >= 0. A real error
  // has errno != 0. Since we cannot inspect the raw int inside Fd,
  // we use a separate sentinel: the stub returns a Fd wrapping -1
  // for idle. We detect this by checking errno — if errno == 0 and
  // the returned Fd equals the "invalid" Fd, it's idle.
  // Actually: the simplest reliable approach is to use a 5-byte err_out
  // where byte 4 is 1 for idle.
  let err_out : FixedArray[Byte] = FixedArray::make(8, b'\x00')
  let fd = ffi_accept5(self.listener, err_out)
  let errno = errno_of(err_out)
  if errno != 0 {
    raise OsError(errno)
  }
  // byte 4 is the idle flag
  if err_out[4] == 1 {
    return None
  }
  Some(fd)
}

///| Serve forever: poll for connections, handle each in its own task.

///| H1 fix: a single long-lived task group wraps the entire loop, so

///| handlers run concurrently — an idle connection does NOT block

///|
/// other clients.
pub async fn UdsServer::serve(
  self : UdsServer,
  interval_ms : Int32,
  handle : async (@types.Fd) -> Unit,
) -> Unit {
  // Swallow task-group errors (the group may raise Error, not UdsError).
  let ok : Bool = try {
    @async.with_task_group() <| group => {
      while true {
        match self.try_accept() {
          Some(conn) =>
            group.spawn_bg(no_wait=true, allow_failure=true) <| () => {
              handle(conn) catch {
                _ => ()
              }
            }
          None => @async.sleep(interval_ms)
        }
      }
    }
    true
  } catch {
    _ => false
  }
  ignore(ok)
}

///|
/// Connect a client to a UDS path and wrap it in an async stream.
pub async fn uds_connect(path : String) -> @raw_fd.RawFdStream raise UdsError {
  if path.length() == 0 || path.length() >= 104 {
    raise BadPath
  }
  let err_out : FixedArray[Byte] = FixedArray::make(4, b'\x00')
  let p = @utf8.encode(path)
  let fd = ffi_connect(p, p.length(), err_out)
  let errno = errno_of(err_out)
  if errno != 0 {
    raise OsError(errno)
  }
  // F11 fix: if RawFdStream construction fails, close the fd
  // (ownership transfers to us, not the stream).
  let stream : @raw_fd.RawFdStream? = Some(@raw_fd.RawFdStream::RawFdStream(fd)) catch {
    _ => None
  }
  match stream {
    Some(s) => s
    None => {
      let _ = ffi_close(fd)
      raise OsError(-1) // stream construction failed
    }
  }
}

///| Close the listener (the socket file is left in place; use

///|
/// `uds_remove` for that).
pub fn UdsServer::close(self : UdsServer) -> Unit {
  let _ = ffi_close(self.listener)
  ignore(self.path)
}

///| Remove the socket file (clean shutdown). Only removes if it is

///|
/// actually a socket (refuses to delete regular files).
pub fn uds_remove(path : String) -> Unit {
  let err_out : FixedArray[Byte] = FixedArray::make(4, b'\x00')
  let p = @utf8.encode(path)
  let _ = ffi_unlink(p, p.length(), err_out)
  ignore(err_out)
}

///|
fn check(
  fd : @types.Fd,
  err_out : FixedArray[Byte],
  what : String,
) -> Unit raise UdsError {
  let errno = errno_of(err_out)
  if errno != 0 {
    raise OsError(errno)
  }
  ignore(fd)
  ignore(what)
}
