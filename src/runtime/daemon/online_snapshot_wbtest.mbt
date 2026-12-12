///|
async test "sync and write identify the failed command when a server key changes" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  @async.with_timeout(5000) <| () => {
    for
      (cmd, op) in [
        ("SYNC", "sync"),
        ("WRITE {\"op\":\"add\",\"type\":2,\"name\":\"test\"}", "write"),
      ] {
      let rt = AgentRuntime::new({
        ..test_runtime().config,
        base_url: "http://127.0.0.1:\{server.addr.port}",
      })
      let session = test_session(rt)
      let changed : Json = {
        "profile": {
          "id": "owner",
          "key": "changed",
          "privateKey": session.snapshot.profile.private_key,
        },
        "ciphers": [],
      }
      @async.with_task_group() <| group => {
        let pending = group.spawn(() => handle_agent_control(rt, cmd))
        let (conn, _) = server.accept()
        defer conn.close()
        let req = conn.read_request()
        assert_true(req.meth == Get && req.path == "/api/sync")
        ignore(conn.read_all())
        conn.send_response(200, "Fixture")
        conn.text.write(changed.stringify())
        conn.end_response()
        assert_eq(
          pending.wait(),
          "ERROR \{op}: protected key changed; password unlock required",
        )
        assert_true(rt.active is None && rt.touchid_cache is None)
      }
    }
  }
}

///|
async test "an expired access token triggers one refresh and retries only the snapshot read" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let rt = AgentRuntime::new({
    ..test_runtime().config,
    base_url: "http://127.0.0.1:\{server.addr.port}",
  })
  let raw = fixture_raw(test_session(rt)).stringify()
  rt.lock()
  assert_true(control_sync(rt).contains("unlock before"))
  rt.touchid_cache = None
  rt.refresh_token = Some("test-refresh")
  @async.with_timeout(5000) <| () => {
    @async.with_task_group() <| group => {
      let _ = group.spawn(() => {
        for
          (path, credential, status, body) in [
            ("/api/sync", "fixture token", 401, ""),
            (
              "/identity/connect/token", "test-refresh", 200, "{\"access_token\":\"next\",\"refresh_token\":\"rotated\"}",
            ),
            ("/api/sync", "next", 200, raw),
            (
              "/identity/connect/token", "rotated", 200, "{\"access_token\":\"last\"}",
            ),
            ("/api/sync", "last", 200, raw),
            ("/api/sync", "last", 401, ""),
            (
              "/identity/connect/token", "rotated", 200, "{\"access_token\":\"retry\"}",
            ),
            ("/api/sync", "retry", 401, ""),
          ] {
          let (conn, _) = server.accept()
          defer conn.close()
          let req = conn.read_request()
          assert_eq(req.path, path)
          let form = @utf8.decode(conn.read_all())
          if path.has_suffix("/token") {
            assert_true(
              req.meth == Post &&
              form ==
              "grant_type=refresh_token&client_id=cli&refresh_token=\{credential}",
            )
          } else {
            assert_true(
              req.meth == Get &&
              req.headers.get("Authorization") == Some("Bearer \{credential}"),
            )
          }
          conn.send_response(status, "Fixture")
          conn.text.write(body)
          conn.end_response()
        }
      })
      assert_eq(control_sync(rt), "ok")
      assert_eq(rt.refresh_token, Some("rotated"))
      assert_true(rt.active is None)
      rt.access_token = None
      assert_eq(control_sync(rt), "ok")
      assert_true(rt.active is None)
      assert_true(control_sync(rt).has_prefix("ERROR"))
      assert_true(rt.access_token is None && rt.active is None)
      assert_eq(rt.refresh_token, Some("rotated"))
    }
  }
}
