///| Unix-domain-socket transport for the ssh-agent server (P1.6).
///|
///| Design (core/async's own accept loop is internal — `wait_read` cannot
///| be called from outside the module):
///| - listen/accept/connect via a small C stub; descriptors come back as
///|   nonblocking + cloexec `@types.Fd`s
///| - accept readiness uses a 20ms sleep-poll (50 wakeups/s idle — the
///|   event loop's timers make this negligible). Swap for real integration
///|   when moonbitlang/async #652 (UDS support) lands
///| - connection handling is fully event-driven: accepted fds are wrapped
///|   in `RawFdStream`, so concurrent clients and interleaved frames work

const EAGAIN_ERRNO : Int = 11

pub suberror UdsError {
  ///| A socket syscall failed (errno attached).
  OsError(Int)
  ///| The path is empty or too long for sockaddr_un.
  BadPath
}

///| Read the errno the stub wrote into its 4-byte out buffer.
///| The stub memcpy's a native int32, so this is a little-endian read on
///| the platforms we target (swap if a big-endian target ever matters).
fn errno_of(err_out : FixedArray[Byte]) -> Int {
  let v = err_out[0].to_uint() |
    ((err_out[1].to_uint() << 8) & 0xFF00U) |
    ((err_out[2].to_uint() << 16) & 0xFF0000U) |
    ((err_out[3].to_uint() << 24) & 0xFF000000U)
  v.reinterpret_as_int()
}

#borrow(path, err_out)
extern "C" fn ffi_listen(
  path : Bytes,
  path_len : Int,
  err_out : FixedArray[Byte]
) -> @types.Fd = "mbw_uds_listen"

#borrow(listener, err_out)
extern "C" fn ffi_accept(
  listener : @types.Fd,
  err_out : FixedArray[Byte]
) -> @types.Fd = "mbw_uds_accept"

#borrow(path, err_out)
extern "C" fn ffi_connect(
  path : Bytes,
  path_len : Int,
  err_out : FixedArray[Byte]
) -> @types.Fd = "mbw_uds_connect"

#borrow(fd)
extern "C" fn ffi_close(fd : @types.Fd) -> Int = "mbw_uds_close"

#borrow(path, err_out)
extern "C" fn ffi_unlink(
  path : Bytes,
  path_len : Int,
  err_out : FixedArray[Byte]
) -> Int = "mbw_uds_unlink"

fn check(
  fd : @types.Fd,
  err_out : FixedArray[Byte],
  what : String
) -> Unit raise UdsError {
  let errno = errno_of(err_out)
  if errno != 0 {
    raise OsError(errno)
  }
  ignore(fd)
  ignore(what)
}

///| A listening UDS server.
pub struct UdsServer {
  listener : @types.Fd
  path : String
}

///| Bind and listen on `path` (removes a stale socket first).
pub fn UdsServer::listen(path : String) -> UdsServer raise UdsError {
  if path.length() == 0 || path.length() >= 104 {
    raise BadPath
  }
  let err_out : FixedArray[Byte] = FixedArray::make(4, b'\x00')
  let p = @utf8.encode(path)
  let fd = ffi_listen(p, p.length(), err_out)
  check(fd, err_out, "listen")
  { listener: fd, path }
}

///| Try to accept one connection (nonblocking): `None` when nothing is
///| pending yet.
pub fn UdsServer::try_accept(self : UdsServer) -> @types.Fd? raise UdsError {
  let err_out : FixedArray[Byte] = FixedArray::make(4, b'\x00')
  let fd = ffi_accept(self.listener, err_out)
  let errno = errno_of(err_out)
  if errno == EAGAIN_ERRNO {
    return None
  }
  if errno != 0 {
    raise OsError(errno)
  }
  Some(fd)
}

///| Serve forever: poll for connections, handle each in its own task.
///| `interval_ms` is the accept poll interval.
pub async fn UdsServer::serve(
  self : UdsServer,
  interval_ms : Int32,
  handle : async (@types.Fd) -> Unit
) -> Unit raise UdsError {
  while true {
    match self.try_accept() {
      Some(conn) => {
        // Handler errors are contained: one bad connection must not take
        // the agent down. Task-group errors are likewise swallowed.
        let ok : Bool = try {
          @async.with_task_group() <| group => {
            group.spawn_bg() <| () => {
              try {
                handle(conn)
              } catch {
                _ => ()
              }
            }
          }
          true
        } catch {
          _ => false
        }
        ignore(ok)
      }
      None => @async.sleep(interval_ms)
    }
  }
}

///| Connect a client to a UDS path and wrap it in an async stream.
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
  try {
    @raw_fd.RawFdStream::RawFdStream(fd)
  } catch {
    _ => {
      raise OsError(errno)
    }
  }
}

///| Close the listener (the socket file is left in place; use
///| `uds_remove` for that).
pub fn UdsServer::close(self : UdsServer) -> Unit {
  let _ = ffi_close(self.listener)
  ignore(self.path)
}

///| Remove the socket file (clean shutdown).
pub fn uds_remove(path : String) -> Unit {
  let err_out : FixedArray[Byte] = FixedArray::make(4, b'\x00')
  let p = @utf8.encode(path)
  let _ = ffi_unlink(p, p.length(), err_out)
  ignore(err_out)
}
