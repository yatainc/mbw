///| Native-only UDS transport test: real socket, real accept loop, real
///| client connection, byte echo through RawFdStream.

async test "uds: listen, serve, connect, echo" {
  let path = "/tmp/mbw_uds_test.sock"
  @uds.uds_remove(path)
  let server = @uds.UdsServer::listen(path)
  @async.with_task_group() <| group => {
    group.spawn_bg(allow_failure = true) <| () => {
      let _ = try {
        server.serve(
          5,
          fd => {
            let stream = try {
              @raw_fd.RawFdStream::RawFdStream(fd)
            } catch {
              _ => {
                return
              }
            }
            let got = try {
              stream.read_exactly(4)
            } catch {
              _ => {
                return
              }
            }
            try {
              stream.write(got)
            } catch {
              _ => ()
            }
          },
        )
      } catch {
        _ => () // listener closed at test end -> accept fails -> exit loop
      }
    }
    let client = try @uds.uds_connect(path) catch {
      _ => abort("connect failed")
    }
    try client.write(b"ping") catch { _ => abort("write failed") }
    let echoed = try client.read_exactly(4) catch {
      _ => abort("read failed")
    }
    assert_eq(echoed, b"ping")
    server.close()
    @uds.uds_remove(path)
  }
}
