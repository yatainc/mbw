///|
async test "daemon: TOTP continuations require exactly six ASCII digits" {
  let rt = test_runtime()
  for verb in ["LOGIN_TOTP", "UNLOCK_TOTP", "TOUCHID_SETUP_TOTP"] {
    for
      code in [
        "", "12345", "1234567", "12345a", "12345\n", "１２３４５６",
      ] {
      let payload : Json = { "code": code, "password": "fixture" }
      assert_eq(
        handle_agent_control(rt, verb + " " + payload.stringify()),
        "ERROR authentication: invalid TOTP request",
      )
    }
    for
      payload in [
        "fixture", "{}", "{\"password\":\"fixture\",\"code\":123456}", "{\"password\":\"fixture\",\"code\":\"000000\",\"code\":\"012345\"}",
      ] {
      assert_eq(
        handle_agent_control(rt, verb + " " + payload),
        "ERROR authentication: invalid TOTP request",
      )
    }
  }
  assert_true(rt.active is None && rt.access_token is None)
}

///|
async test "daemon: typed challenges only; one grant per request, no fallback or session on rejection" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let cfg = {
    ..test_runtime().config,
    base_url: "http://127.0.0.1:\{server.addr.port}",
  }
  let rt = AgentRuntime::new(cfg)
  let challenge = "{\"error\":\"invalid_grant\",\"TwoFactorProviders2\":{\"0\":null}}"
  let unsupported = "{\"error\":\"invalid_grant\",\"TwoFactorProviders2\":{\"1\":null}}"
  let generic = "{\"error\":\"invalid_grant\",\"error_description\":\"fixture private detail\"}"
  let success = "{\"access_token\":\"fixture-access\",\"refresh_token\":\"fixture-refresh\",\"key\":\"fixture-key\",\"TwoFactorToken\":\"fixture-device\"}"
  let reply = " {\"password\":\"fixture\",\"code\":\"012345\"}"
  let mut grants = 0
  @async.with_timeout(10000) <| () => {
    @async.with_task_group() <| group => {
      async fn attempt(
        runtime : AgentRuntime,
        command : String,
        provider : String,
        factor : String,
        status : Int32,
        response : String,
      ) -> String {
        let before = grants
        let _ = group.spawn(() => {
          for
            (path, http_status, body) in [
              (
                "/identity/accounts/prelogin", 200, "{\"kdf\":0,\"kdfIterations\":2}",
              ),
              ("/identity/connect/token", status, response),
            ] {
            let (conn, _) = server.accept()
            defer conn.close()
            let req = conn.read_request()
            assert_eq(req.path, path)
            let form = @utf8.decode(conn.read_all())
            if path.has_suffix("/token") {
              grants += 1
              let fields = form.split("&").map(StringView::to_owned).collect()
              assert_true(fields.contains("twoFactorProvider=" + provider))
              assert_true(fields.contains("twoFactorToken=" + factor))
            }
            conn.send_response(http_status, "Fixture")
            conn.text.write(body)
            conn.end_response()
          }
        })
        let result = handle_agent_control(runtime, command)
        assert_eq(grants, before + 1)
        result
      }
      for
        (verb, label) in [
          ("LOGIN", "login"),
          ("UNLOCK", "unlock"),
          ("TOUCHID_SETUP", "unlock"),
        ] {
        assert_eq(
          attempt(rt, verb + " fixture", "", "", 400, challenge),
          "TOTP_REQUIRED",
        )
        assert_eq(
          attempt(rt, verb + "_TOTP" + reply, "0", "012345", 400, challenge),
          "ERROR " + label + ": authenticator code rejected",
        )
        assert_eq(
          attempt(rt, verb + " fixture", "", "", 400, generic),
          "ERROR " + label + ": login failed (HTTP 400)",
        )
        assert_eq(
          attempt(rt, verb + " fixture", "", "", 400, unsupported),
          "ERROR " +
          label +
          ": server requires an unsupported two-step login method",
        )
        assert_true(
          rt.active is None &&
          rt.access_token is None &&
          rt.touchid_cache is None,
        )
      }
      assert_eq(
        attempt(rt, "LOGIN_TOTP" + reply, "0", "012345", 200, success),
        "ok",
      )
      assert_eq(handle_agent_control(rt, "LOCK"), "ok")
      assert_eq(
        attempt(rt, "LOGIN fixture", "5", "fixture-device", 400, challenge),
        "TOTP_REQUIRED",
      )
      assert_eq(
        attempt(rt, "LOGIN fixture", "", "", 400, challenge),
        "TOTP_REQUIRED",
      )
      assert_eq(
        attempt(rt, "LOGIN_TOTP" + reply, "0", "012345", 200, success),
        "ok",
      )
      assert_true(
        attempt(rt, "LOGIN fixture", "5", "fixture-device", 400, unsupported).contains(
          "unsupported",
        ),
      )
      assert_eq(
        attempt(rt, "LOGIN fixture", "", "", 400, challenge),
        "TOTP_REQUIRED",
      )
      assert_eq(
        attempt(AgentRuntime::new(cfg), "LOGIN fixture", "", "", 400, challenge),
        "TOTP_REQUIRED",
      )
    }
  }
}
