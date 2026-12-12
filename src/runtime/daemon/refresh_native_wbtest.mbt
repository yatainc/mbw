///|
async test "acknowledged SSH create retains its receipt on sync failure or lock during POST" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let rt = AgentRuntime::new({
    ..test_runtime().config,
    base_url: "http://127.0.0.1:\{server.addr.port}",
  })
  let session = test_session(rt)
  rt.touchid_cache = None
  rt.policy.allow("item:new", "write")
  let id = "12345678-1234-4123-8123-123456789abc"
  let raw : Json = {
    "profile": {
      "id": "owner",
      "key": session.snapshot.profile.key,
      "privateKey": session.snapshot.profile.private_key,
    },
    "ciphers": [],
  }
  for lock in [false, true] {
    async fn reply(
      verb : @http.RequestMethod,
      path : String,
      status : Int32,
      response : Json,
    ) -> Bytes {
      let (conn, _) = server.accept()
      defer conn.close()
      let req = conn.read_request()
      assert_true(req.meth == verb && req.path == path)
      let body = conn.read_all()
      if lock && verb == Post {
        assert_eq(handle_agent_control(rt, "LOCK"), "ok")
      }
      conn.send_response(status, "Fixture")
      conn.text.write(response.stringify())
      conn.end_response()
      body
    }
    @async.with_timeout(5000) <| () => {
      @async.with_task_group() <| group => {
        let pending = group.spawn(() => {
          handle_agent_control(
            rt, "WRITE {\"op\":\"add\",\"name\":\"fixture\",\"type\":5}",
          )
        })
        ignore(reply(Get, "/api/sync", 200, raw))
        let created = reply(Post, "/api/ciphers", 200, {
          "id": id,
          "privateKey": "must not be echoed",
        })
        if !lock {
          ignore(reply(Get, "/api/sync", 503, "must not be echoed"))
        }
        guard @json.parse(@utf8.decode(created))
          is { "sshKey": { "publicKey": line, "keyFingerprint": fp, .. }, .. } else {
          fail("missing SSH key")
        }
        let key = session.vault_keys.user_key
        let expected : Json = {
          "id": id,
          "publicKey": @utf8.decode(payload_plain(line, key)),
          "fingerprint": @utf8.decode(payload_plain(fp, key)),
          "syncPending": true,
        }
        assert_true(@json.parse(pending.wait()) == expected)
        assert_eq(rt.active is None, lock)
      }
    }
  }
}
