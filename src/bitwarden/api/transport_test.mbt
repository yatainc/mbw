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
async test "token endpoint classifies challenges and sends only the selected credential" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let ep : @api.Endpoints = {
    api: "",
    identity: "http://127.0.0.1:\{server.addr.port}/identity",
  }
  let plain = "&twoFactorToken=&twoFactorProvider="
  let challenge = "{\"error\":\"invalid_grant\",\"TwoFactorProviders\":[\"1\",\"0\"],\"TwoFactorProviders2\":{\"0\":null,\"1\":{}}}"
  let cases = [
    (400, challenge, plain, "totp"),
    (
      400, "{\"error\":\"invalid_grant\",\"twoFactorProviders\":[1,0]}", plain, "totp",
    ),
    (
      400, "{\"error\":\"invalid_grant\",\"TwoFactorProviders\":[\"0\"]}", plain,
      "totp",
    ),
    (
      400, "{\"error\":\"invalid_grant\",\"TwoFactorProviders2\":{\"7\":{\"0\":null}}}",
      plain, "unsupported",
    ),
    (
      400, "{\"error\":\"invalid_grant\",\"TwoFactorProviders\":[5]}", plain, "unsupported",
    ),
    (
      400, "{\"error\":\"invalid_grant\",\"error_description\":\"private fixture\"}",
      plain, "status",
    ),
    (400, "not json", plain, "status"),
    (400, challenge + " ".repeat(16384), plain, "status"),
    (401, challenge, plain, "status"),
    (
      200, "{\"access_token\":\"a\",\"refresh_token\":\"r\",\"Key\":\"k\",\"TwoFactorToken\":\"device+/=\"}",
      "&twoFactorToken=001234&twoFactorProvider=0&twoFactorRemember=1", "issued",
    ),
    (
      200, "{\"access_token\":\"a\",\"refresh_token\":\"r\",\"Key\":\"k\"}", "&twoFactorToken=device%2B%2F%3D&twoFactorProvider=5",
      "ok",
    ),
  ]
  @async.with_task_group() <| group => {
    let _ = group.spawn(() => {
      for (status, response, suffix, _) in cases {
        let (conn, _) = server.accept()
        defer conn.close()
        let req = conn.read_request()
        assert_true(req.meth == Post && req.path == "/identity/connect/token")
        assert_true(
          req.headers.get("Content-Type") ==
          Some("application/x-www-form-urlencoded"),
        )
        let form = @utf8.decode(conn.read_all())
        assert_true(
          form.split_once("&devicePushToken=") is Some((_, fields)) &&
          fields == suffix,
        )
        conn.send_response(status, "Fixture")
        conn.text.write(response)
        conn.end_response()
      }
    })
    let mut remembered : String? = None
    for (status, _, _, expected) in cases {
      let totp = if expected == "issued" { Some("001234") } else { None }
      let actual = try {
        let res = @api.login(
          ep,
          "fixture",
          "hash",
          "device",
          totp?,
          remembered?,
        )
        remembered = res.two_factor_token
        if remembered == Some("device+/=") {
          "issued"
        } else if remembered is None {
          "ok"
        } else {
          "unexpected"
        }
      } catch {
        @api.TotpRequired => "totp"
        @api.UnsupportedTwoFactor => "unsupported"
        @api.Status(s) if s == status => "status"
        _ => "unexpected"
      }
      assert_eq(actual, expected)
    }
  }
}

///|
async test "refresh grant rotates optionally and rejects only authoritative invalid_grant" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let ep : @api.Endpoints = {
    api: "",
    identity: "http://127.0.0.1:\{server.addr.port}/identity",
  }
  let rejection = "{\"error\":\"invalid_grant\",\"error_description\":\"fixture-private\"}"
  let cases = [
    (200, "{\"access_token\":\"a\",\"refresh_token\":\"r\"}", "rotated"),
    (200, "{\"access_token\":\"a\"}", "unchanged"),
    (200, "{\"access_token\":\"a\",\"refresh_token\":null}", "unchanged"),
    (200, "{\"refresh_token\":\"fixture-private\"}", "invalid access"),
    (
      200, "{\"access_token\":\"a\",\"refresh_token\":false}", "invalid rotation",
    ),
    (200, "fixture-private", "invalid JSON"),
    (400, rejection, "rejected"),
    (400, "{\"error_description\":\"invalid_grant\"}", "status"),
    (400, "{\"error\":\"INVALID_GRANT\"}", "status"),
    (400, "{\"error\":\"other\",\"error\":\"invalid_grant\"}", "status"),
    (400, rejection + " ".repeat(16384), "status"),
    (401, rejection, "status"),
    (503, rejection, "status"),
    (0, "", "disconnected"),
  ]
  @async.with_task_group() <| group => {
    let _ = group.spawn(() => {
      for (status, body, _) in cases {
        let (conn, _) = server.accept()
        defer conn.close()
        let req = conn.read_request()
        assert_true(req.meth == Post && req.path == "/identity/connect/token")
        assert_true(
          req.headers.get("Content-Type") ==
          Some("application/x-www-form-urlencoded"),
        )
        assert_true(req.headers.get("Authorization") is None)
        assert_true(
          conn.read_all() ==
          b"grant_type=refresh_token&client_id=cli&refresh_token=fixture%2B%26%3D",
        )
        if status != 0 {
          conn.send_response(status, "Fixture")
          conn.text.write(body)
          conn.end_response()
        }
      }
    })
    for (status, _, expected) in cases {
      let actual = try {
        let res = @api.refresh_session(ep, "fixture+&=")
        match (res.access_token, res.refresh_token) {
          ("a", Some("r")) => "rotated"
          ("a", None) => "unchanged"
          _ => "unexpected"
        }
      } catch {
        @api.RefreshRejected => "rejected"
        @api.Status(s) if s == status => "status"
        @api.HttpError::BadResponse("invalid JSON") => "invalid JSON"
        @api.HttpError::BadResponse("refresh: invalid access token") =>
          "invalid access"
        @api.HttpError::BadResponse("refresh: invalid refresh token") =>
          "invalid rotation"
        @api.RequestFailed("request failed") => "disconnected"
        _ => "unexpected"
      }
      assert_eq(actual, expected)
    }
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
