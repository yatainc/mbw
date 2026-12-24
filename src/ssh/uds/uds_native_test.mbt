///|
async fn with_socket_dir(name : String, run : async (String) -> Unit) -> Unit {
  let dir = "/tmp/mbw-uds-\{@async.now()}-\{name}"
  @fs.mkdir(dir, permission=0o700)
  defer @fs.remove(dir, recursive=true)
  run(dir)
}

///|
async test "uds: duplicate startup must not replace the original listener" {
  with_socket_dir("duplicate") <| dir => {
    let path = dir + "/agent.sock"
    let server = @uds.UdsServer::listen(path)
    defer server.close()
    let refused = try {
      let duplicate = @uds.UdsServer::listen(path)
      duplicate.close()
      false
    } catch {
      @uds.OsError(_) | @uds.BadPath => true
    }
    assert_true(refused)
    @async.with_timeout(1000) <| () => {
      @async.with_task_group() <| group => {
        group.spawn_bg(no_wait=true) <| () => {
          server.serve(5, fd => {
            let stream = @raw_fd.RawFdStream::RawFdStream(fd)
            defer stream.close()
            stream.write(stream.read_exactly(4))
          })
        }
        let client = @uds.uds_connect(path)
        defer client.close()
        client.write(b"ping")
        assert_eq(client.read_exactly(4), b"ping")
      }
    }
  }
}

///|
async test "uds: listener rejects a non-private directory" {
  with_socket_dir("shared") <| dir => {
    let shared = dir + "/shared"
    @fs.mkdir(shared, permission=0o700)
    // mkdir alone would leave this directory private under umask 077.
    @fs.chmod(shared, 0o755)
    let refused = try {
      let listener = @uds.UdsServer::listen(shared + "/agent.sock")
      listener.close()
      false
    } catch {
      @uds.OsError(_) | @uds.BadPath => true
    }
    assert_true(refused)
  }
}

///|
async test "uds: client refuses unsafe paths and listener only removes its own socket" {
  with_socket_dir("path") <| dir => {
    let private = dir + "/private"
    @fs.mkdir(private, permission=0o700)
    let path = private + "/agent.sock"
    let server = @uds.UdsServer::listen(path)
    defer server.close()
    let link = dir + "/link"
    @fs.symlink(link, target=private)
    for
      (candidate, invalid_mode) in [(link + "/agent.sock", false), (path, true)] {
      if invalid_mode {
        @fs.chmod(path, 0o666)
      }
      let refused = try {
        let client = @uds.uds_connect(candidate)
        client.close()
        false
      } catch {
        @uds.OsError(_) | @uds.BadPath => true
      }
      assert_true(refused)
    }
    @fs.remove(path)
    @fs.write_text(path, "replacement")
    server.close()
    assert_eq(@fs.read_text(path), "replacement")
  }
}
