///|
async test "public transport matches bw and Vaultwarden routes; trash is never DELETE" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let ep : @api.Endpoints = {
    api: "http://127.0.0.1:\{server.addr.port}/api",
    identity: "",
  }
  let payload : Json = {
    "name": "fixture-ciphertext",
    "encryptedFor": "fixture-user",
    "lastKnownRevisionDate": "2025-10-01T00:00:00.000Z",
  }
  @async.with_task_group() <| group => {
    let _ = group.spawn(() => {
      for
        (meth, path, body, status) in [
          (@http.Get, "/api/sync", false, 200),
          (Post, "/api/folders", true, 200),
          (Post, "/api/ciphers", true, 200),
          (Put, "/api/ciphers/item-1", true, 200),
          (Put, "/api/ciphers/item-1/delete", false, 200),
          (Put, "/api/ciphers/item-1/delete", false, 204),
          (Post, "/api/ciphers", true, 422),
        ] {
        let (conn, _) = server.accept()
        defer conn.close()
        let req = conn.read_request()
        assert_true(req.meth == meth)
        assert_eq(req.path, path)
        assert_true(req.headers.get("Authorization") == Some("Bearer fixture"))
        if meth == Get {
          assert_true(
            req.headers.get("Bitwarden-Client-Version") ==
            Some(@api.CLIENT_VERSION),
          )
        }
        if body {
          assert_true(
            req.headers.get("Content-Type") == Some("application/json"),
          )
          assert_true(@json.parse(@utf8.decode(conn.read_all())) == payload)
        } else {
          assert_true(conn.read_all().is_empty())
        }
        conn.send_response(status, "Fixture")
        if status == 422 {
          conn.text.write("fixture error body")
        } else if !path.has_suffix("/delete") {
          conn.text.write("{\"unknown\":true}")
        }
        conn.end_response()
      }
    })
    let expected : Json = { "unknown": true }
    assert_true(@api.sync_raw(ep, "fixture") == expected)
    assert_true(@api.create_folder(ep, "fixture", payload) == expected)
    assert_true(@api.create_cipher(ep, "fixture", payload) == expected)
    assert_true(
      @api.update_cipher(ep, "fixture", "item-1", payload) == expected,
    )
    @api.trash_cipher(ep, "fixture", "item-1")
    @api.trash_cipher(ep, "fixture", "item-1")
    let rejected = try {
      ignore(@api.create_cipher(ep, "fixture", payload))
      false
    } catch {
      @api.Status(422) => true
      _ => false
    }
    assert_true(rejected)
  }
}

///|
async test "reject unsafe cipher IDs before attempting transport" {
  let ep : @api.Endpoints = { api: "not-a-url", identity: "", }
  for id in ["", ".", "..", "a/b", "%2f", "a?b", "a#b"] {
    let invalid = try {
      @api.trash_cipher(ep, "fixture", id)
      false
    } catch {
      @api.RequestFailed("invalid cipher ID") => true
      _ => false
    }
    assert_true(invalid)
  }
}
