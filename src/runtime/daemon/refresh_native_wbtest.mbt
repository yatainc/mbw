///|
/// Each test owns its directory. load_touchid only needs a real path for scope binding.
async fn cache_fixture() -> (String, String) {
  let dir = "/tmp/mbw-cache-" + @hex.encode(@moonseed.bytes(12, @system.source))
  @fs.mkdir(dir, permission=0o700)
  errdefer @fs.remove(dir, recursive=true)
  let socket = dir + "/sock"
  @fs.write_text(socket, "fixture", permission=0o600)
  (dir, socket)
}

///|
async test "lazy refresh commits rotation before sync; rejection removes only online credentials" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let rt = AgentRuntime::new({
    ..test_runtime().config,
    base_url: "http://127.0.0.1:\{server.addr.port}",
  })
  let session = test_session(rt)
  let raw = fixture_raw(session)
  let fresh = { ..session, snapshot: full_sync(raw), }
  rt.active = Some(fresh)
  rt.touchid_cache = None
  let (dir, socket) = cache_fixture()
  defer @fs.remove(dir, recursive=true)
  rt.load_touchid(socket)
  let kek = Bytes::make(64, b'\x11')
  rt.cache_kek = Some(kek)
  rt.access_token = None
  rt.refresh_token = Some("first")
  rt.remembered = Some("remember")
  assert_true(rt.save_cache(fresh, kek, "wrapped", 100L))
  async fn saved_refresh() -> String? {
    let restarted = AgentRuntime::new(rt.config)
    restarted.load_touchid(socket)
    assert_true(
      restarted.active is None &&
      restarted.cache_kek is None &&
      restarted.refresh_token is None &&
      restarted.remembered is None &&
      restarted.access_token is None,
    )
    guard restarted.touchid_cache is Some(cache) &&
      restarted.touchid_scope() is Some(scope) else {
      fail("missing protected cache")
    }
    let (content, _, _) = open_cache(restarted, scope, cache, kek)
    assert_eq(content.remembered, Some("remember"))
    content.refresh
  }
  @async.with_timeout(10000) <| () => {
    @async.with_task_group() <| group => {
      let _ = group.spawn(() => {
        for
          (path, status, body) in [
            ("/identity/connect/token", 503, "{}"),
            ("/identity/connect/token", 401, "gateway login required"),
            (
              "/identity/connect/token", 200, "{\"access_token\":\"access\",\"refresh_token\":\"rotated\"}",
            ),
            ("/api/sync", 200, raw.stringify()),
            ("/identity/connect/token", 400, "{\"error\":\"invalid_grant\"}"),
          ] {
          let (conn, _) = server.accept()
          defer conn.close()
          let req = conn.read_request()
          assert_eq(req.path, path)
          let data = @utf8.decode(conn.read_all())
          if path == "/api/sync" {
            assert_eq(saved_refresh(), Some("rotated"))
          } else {
            assert_true(
              data.contains(
                if status == 400 {
                  "refresh_token=rotated"
                } else {
                  "refresh_token=first"
                },
              ),
            )
          }
          conn.send_response(status, "Fixture")
          conn.text.write(body)
          conn.end_response()
        }
      })
      for reason in ["could not refresh", "mbw login"] {
        assert_true(control_sync(rt).contains(reason))
        assert_true(rt.active is Some(_))
        assert_eq(saved_refresh(), Some("first"))
      }
      assert_eq(control_sync(rt), "ok")
      rt.access_token = None
      assert_true(control_sync(rt).contains("mbw login"))
      assert_true(rt.active is Some(_))
      assert_eq(saved_refresh(), None)
      assert_true(control_sync(rt).contains("mbw login"))
      assert_eq(control_remove_touchid(rt), "ok")
      assert_true(
        !@fs.exists(socket + ".touchid") &&
        rt.remembered is None &&
        rt.active is None &&
        rt.access_token is None &&
        rt.refresh_token is None,
      )
    }
  }
}

///|
async test "retiring an item before mutation also retires it from the next restored snapshot" {
  let rt = test_runtime()
  let session = test_session(rt)
  guard fixture_raw(session) is Object(raw) else { fail("missing fixture") }
  raw["ciphers"] = Json::array([
    { "type": 2, "id": "retired", "name": "fixture" },
    { "type": 2, "id": "retained", "name": "fixture" },
  ])
  let fresh = { ..session, snapshot: full_sync(Json::object(raw)), }
  rt.active = Some(fresh)
  rt.touchid_cache = None
  let (dir, socket) = cache_fixture()
  defer @fs.remove(dir, recursive=true)
  rt.load_touchid(socket)
  let kek = Bytes::make(64, b'\x33')
  rt.cache_kek = Some(kek)
  assert_true(rt.save_cache(fresh, kek, "wrapped", 100L))
  // A failed retirement means no write was sent. Keep the current item visible.
  let stage = socket + ".touchid.stage"
  @fs.mkdir(stage, permission=0o700)
  assert_false(retire_cached_item(rt, fresh, "retired"))
  guard rt.active is Some(unchanged) else { fail("lost current session") }
  assert_eq(unchanged.snapshot.cipher_entries.map(c => c.id), [
    "retired", "retained",
  ])
  @fs.remove(stage)
  rt.load_touchid(socket)
  assert_true(retire_cached_item(rt, fresh, "retired"))
  let restarted = AgentRuntime::new(rt.config)
  restarted.load_touchid(socket)
  guard restarted.touchid_cache is Some(cache) &&
    restarted.touchid_scope() is Some(scope) else {
    fail("missing registration")
  }
  let (_, sync, _) = open_cache(restarted, scope, cache, kek)
  assert_eq(sync.cipher_entries.map(c => c.id), ["retained"])
  assert_true(
    sync.raw
    is {
      "futureSyncField": { "fixture": True, .. },
      "folders": [{ "id": String("folder-fixture"), .. }],
      ..
    },
  )
}

///|
async test "failed cache publication preserves unchanged enrollment, not an observed stale vault" {
  let rt = test_runtime()
  let fixture = test_session(rt)
  let sync = full_sync(fixture_raw(fixture))
  let session = { ..fixture, snapshot: sync, }
  rt.active = Some(session)
  rt.touchid_cache = None
  let (dir, socket) = cache_fixture()
  defer @fs.remove(dir, recursive=true)
  rt.load_touchid(socket)
  let kek = Bytes::make(64, b'D')
  rt.cache_kek = Some(kek)
  assert_true(rt.save_cache(session, kek, "wrapped", 100L))
  let before = @fs.read_binary(socket + ".touchid")
  // A non-file at the reserved staging name prevents real filesystem publication.
  let stage = socket + ".touchid.stage"
  @fs.mkdir(stage, permission=0o700)
  assert_false(rt.save_cache(session, kek, "replacement", 101L))
  assert_eq(@fs.read_binary(socket + ".touchid"), before)
  @fs.remove(stage)
  rt.load_touchid(socket)
  // Force failure preparing the replacement, with deletion still permitted.
  rt.cache_kek = Some(b"bad-length")
  let reordered = full_sync({
    "futureSyncField": { "nested": [sync.profile.key], "fixture": true },
    "folders": [{ "id": "folder-fixture" }],
    "profile": {
      "futureProfileField": "retained",
      "privateKey": sync.profile.private_key,
      "key": sync.profile.key,
    },
    "ciphers": [],
  })
  assert_eq(reordered.raw, sync.raw)
  assert_not_eq(reordered.raw.stringify(), sync.raw.stringify())
  assert_eq(
    publish_sync(rt, session, reordered),
    Err("could not save local vault"),
  )
  assert_eq(@fs.read_binary(socket + ".touchid"), before)
  let restarted = AgentRuntime::new(rt.config)
  restarted.load_touchid(socket)
  guard restarted.touchid_cache is Some(cache) &&
    restarted.touchid_scope() is Some(scope) else {
    fail("lost enrollment")
  }
  let (_, reopened, _) = open_cache(restarted, scope, cache, kek)
  assert_eq(reopened.raw, cache_snapshot(sync))
  guard sync.raw is Object(fields) && rt.active is Some(active) else {
    fail("missing snapshot")
  }
  let changed = fields.copy()
  changed["folders"] = Json::array([])
  assert_eq(
    publish_sync(rt, active, full_sync(Json::object(changed))),
    Err("could not save local vault"),
  )
  assert_false(@fs.exists(socket + ".touchid"))
}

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

///|
async test "LOCK during wrapping cannot revive a removed item or discard an unchanged enrollment" {
  let (dir, socket) = cache_fixture()
  defer @fs.remove(dir, recursive=true)
  let rt = test_runtime()
  let session = test_session(rt)
  let keys = @kdf.derive_keys(rt.config.email, "fixture", @kdf.Pbkdf2Sha256(2))
  let user = session.vault_keys.user_key
  let wrapped_user = @encstring.encrypt_symmetric(
    keys.enc_key,
    keys.mac_key,
    Bytes::make(16, b'I'),
    user.enc_key + user.mac_key,
  ).serialize()
  let profile : Json = {
    "key": wrapped_user,
    "privateKey": session.snapshot.profile.private_key,
  }
  let original = full_sync({
    "profile": profile,
    "ciphers": [{ "type": 2, "id": "removed", "name": "fixture" }],
  })
  rt.touchid_cache = None
  rt.load_touchid(socket)
  assert_true(
    rt.save_cache(
      { ..session, snapshot: original, },
      Bytes::make(64, b'K'),
      "wrapped",
      100L,
    ),
  )
  rt.lock()
  for
    (sync, keep) in [
      (original, true),
      (full_sync({ "profile": profile, "ciphers": [] }), false),
    ] {
    let result = finish_unlock(rt, sync, keys, "late", enroll=false, wrap=(_, _) => {
      ignore(handle_agent_control(rt, "LOCK"))
      Some("late wrap")
    })
    assert_eq(result, "ERROR unlock: session changed")
    assert_true(rt.active is None && rt.cache_kek is None)
    let restarted = AgentRuntime::new(rt.config)
    restarted.load_touchid(socket)
    assert_eq(restarted.touchid_cache is Some(_), keep)
    assert_eq(@fs.exists(socket + ".touchid"), keep)
  }
}

///|
async test "legacy enrollment refuses setup, unlock and removal without modification" {
  let rt = test_runtime()
  let (dir, socket) = cache_fixture()
  defer @fs.remove(dir, recursive=true)
  let original = "{\"version\":1,\"cache\":{}}"
  @fs.write_text(socket + ".touchid", original, permission=0o600)
  rt.load_touchid(socket)
  for cmd in ["TOUCHID_UNLOCK", "TOUCHID_SETUP fixture", "TOUCHID_REMOVE"] {
    assert_true(handle_agent_control(rt, cmd).contains("old CLI"))
    assert_eq(@fs.read_text(socket + ".touchid"), original)
  }
}
