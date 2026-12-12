///|
#cfg(target="native")
async test "LOCK and STOP take effect before the outstanding HTTP response" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let sync = "/api/sync"
  let token = "/identity/connect/token"
  let late_grant = "{\"access_token\":\"late\",\"refresh_token\":\"late\",\"key\":\"key\",\"TwoFactorToken\":\"device\"}"
  @async.with_timeout(10000) <| () => {
    for interrupt in ["LOCK", "STOP"] {
      for
        (cmd, endpoint, status) in [
          ("SYNC", sync, 200),
          ("WRITE {\"op\":\"add\",\"name\":\"test\",\"type\":2}", sync, 200),
          ("LOGIN fixture", token, 200),
          ("SYNC", token, 400),
          ("SYNC", token, 200),
        ] {
        let rt = AgentRuntime::new({
          ..test_runtime().config,
          base_url: "http://127.0.0.1:\{server.addr.port}",
        })
        let session = test_session(rt)
        let key = seal_key(
          session.sealing_key,
          @keys.Ed25519(Bytes::make(32, 1), Bytes::make(32, 2)),
          "fixture",
        )
        session.ssh_keys.push(key)
        rt.policy.allow("*", "sign")
        let sign = test_sign_request(key.blob)
        assert_true(handle_agent_request(rt, sign) is @msg.SignResponse(_))
        rt.refresh_token = Some("original")
        if cmd == "SYNC" && endpoint == token {
          rt.access_token = None
        }
        let before_access = rt.access_token
        @async.with_task_group() <| group => {
          let pending = group.spawn(() => handle_agent_control(rt, cmd))
          if cmd == "LOGIN fixture" {
            let (conn, _) = server.accept()
            defer conn.close()
            assert_eq(conn.read_request().path, "/identity/accounts/prelogin")
            ignore(conn.read_all())
            conn.send_response(200, "Fixture")
            conn.text.write("{\"kdf\":0,\"kdfIterations\":2}")
            conn.end_response()
          }
          let (conn, _) = server.accept()
          defer conn.close()
          assert_eq(conn.read_request().path, endpoint)
          ignore(conn.read_all())
          // While HTTP is pending, only local reads, signing and lock/stop remain available.
          for
            other in [
              "SYNC", "LOGIN fixture", "UNLOCK fixture", "TOUCHID_SETUP fixture",
              "TOUCHID_REMOVE", "TOUCHID_UNLOCK", "WRITE {}", "WRITE_RESOLVE {}",
            ] {
            assert_true(handle_agent_control(rt, other).contains("in progress"))
          }
          assert_true(handle_agent_control(rt, "STATUS").has_prefix("unlocked"))
          assert_true(handle_agent_request(rt, sign) is @msg.SignResponse(_))
          assert_eq(handle_agent_control(rt, interrupt), "ok")
          assert_eq(rt.running, interrupt != "STOP")
          let denied = if rt.running {
            "ERROR vault locked"
          } else {
            "ERROR agent stopping"
          }
          assert_eq(handle_agent_control(rt, "ITEM_LIST {}"), denied)
          assert_true(handle_agent_request(rt, sign) is @msg.Failure)

          conn.send_response(status, "Fixture")
          let reply = if status == 400 {
            "{\"error\":\"invalid_grant\"}"
          } else if endpoint == token {
            late_grant
          } else {
            fixture_raw(session).stringify()
          }
          conn.text.write(reply)
          conn.end_response()
          assert_true(pending.wait().contains("session changed"))
          assert_true(rt.active is None && rt.touchid_cache is Some(_))
          assert_true(rt.remembered is None)
          assert_true(handle_agent_request(rt, sign) is @msg.Failure)
          if interrupt == "STOP" {
            assert_true(rt.access_token is None && rt.refresh_token is None)
          } else {
            assert_eq(rt.access_token, before_access)
            assert_eq(rt.refresh_token, Some("original"))
            assert_true(
              handle_agent_control(rt, "SYNC").contains("unlock before"),
            )
          }
        }
      }
    }
  }
}
