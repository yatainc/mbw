///|
async test "item reads require an active full session; old read verbs do not dispatch" {
  let rt = test_runtime()
  for verb in ["GET", "PASSWORD", "USERNAME", "NOTE", "TOTP"] {
    assert_eq(
      handle_agent_control(rt, verb + " login"),
      "ERROR unknown command",
    )
  }
  for verb in ["ITEM_LIST", "ITEM_GET"] {
    assert_eq(handle_agent_control(rt, verb + " {}"), "ERROR vault locked")
  }
  let session = test_session(rt)
  rt.active = Some({ ..session, ssh_only: true, })
  for verb in ["ITEM_LIST", "ITEM_GET"] {
    assert_eq(
      handle_agent_control(rt, verb + " {}"),
      "ERROR SSH-only session; full vault unlock required",
    )
  }
}

///|
test "clearing a login or secure note reads back as zero bytes, not a missing field" {
  let keys = test_session(test_runtime()).vault_keys
  for kind in [1, 2] {
    let item = write_cipher_body(
      { "name": "fixture", "type": kind, "notes": "" },
      None,
      "owner",
      None,
      keys,
      "",
    )
    assert_eq(item_read_field(item, keys, "note"), "")
  }
}

///|
async test "offline item reads: metadata, reveal, raw field framing and policy" {
  let rt = test_runtime()
  let session = test_session(rt)
  let login : Json = {
    "id": "l",
    "name": sel_enc("example"),
    "type": 1,
    "notes": sel_enc("文\n\n"),
    "login": {
      "password": sel_enc("ERROR fixture"),
      "username": sel_enc("alice"),
      "totp": sel_enc("JBSWY3DP"),
    },
  }
  let ssh : Json = {
    "id": "s",
    "name": sel_enc("signing"),
    "type": 5,
    "sshKey": {
      "publicKey": sel_enc("fixture-public"),
      "privateKey": sel_enc("fixture-private"),
    },
  }
  let snapshot = { ..session.snapshot, raw: { "ciphers": [login, ssh] }, }
  rt.active = Some({ ..session, snapshot, })
  rt.access_token = None
  let get = (req : Json) => "ITEM_GET " + req.stringify()
  let req : Json = { "name": "example" }
  assert_eq(handle_agent_control(rt, get(req)), "ERROR denied by policy")
  rt.policy.allow("item:l", "read")
  rt.policy.allow("item:s", "read")
  let metadata : Json = {
    "id": "l",
    "title": "example",
    "category": "login",
    "folder": Json::null(),
    "username": "alice",
  }
  let response = handle_agent_control(rt, get(req))
  guard response.strip_prefix("ok\n") is Some(value) else {
    fail("metadata read failed")
  }
  assert_eq(@json.parse(value.to_owned()), metadata)
  assert_eq(handle_agent_control(rt, "ITEM_LIST {}"), "ERROR denied by policy")
  rt.policy.allow("*", "list")
  let list = handle_agent_control(rt, "ITEM_LIST {\"category\":\"login\"}")
  guard list.strip_prefix("ok\n") is Some(rows) else { fail("list failed") }
  assert_eq(@json.parse(rows.to_owned()), Json::array([metadata]))
  for field in ["password", "note"] {
    assert_eq(
      handle_agent_control(rt, get({ "name": "example", "field": field })),
      "ERROR field requires --reveal",
    )
  }
  assert_eq(
    handle_agent_control(
      rt,
      get({ "name": "example", "field": "password", "reveal": true }),
    ),
    "ok\nERROR fixture",
  )
  assert_eq(
    handle_agent_control(
      rt,
      get({ "name": "example", "field": "note", "reveal": true }),
    ),
    "ok\n文\n\n",
  )
  assert_eq(
    handle_agent_control(rt, get({ "name": "signing", "field": "public-key" })),
    "ok\nfixture-public",
  )
  assert_eq(
    handle_agent_control(
      rt,
      get({ "name": "signing", "field": "private-key", "reveal": true }),
    ),
    "ERROR invalid item request",
  )
  assert_eq(
    handle_agent_control(
      rt,
      get({ "name": "signing", "field": "password", "reveal": true }),
    ),
    "ERROR field unavailable",
  )
  assert_true(
    rt.audit.events.last()
    is Some({ key: "s", action: "read", result: "error", .. }),
  )
  let otp = get({ "name": "example", "field": "otp" })
  assert_eq(handle_agent_control(rt, otp), "ERROR denied by policy")
  assert_true(
    rt.audit.events.last()
    is Some({ key: "l", action: "totp", result: "denied", .. }),
  )
  rt.policy.allow("item:l", "totp")
  let code = handle_agent_control(rt, otp)
  guard code.strip_prefix("ok\n") is Some(digits) else {
    fail("OTP read failed")
  }
  assert_true(
    rt.audit.events.last()
    is Some({ key: "l", action: "totp", result: "ok", .. }),
  )
  assert_eq(digits.length(), 6)
  assert_true(digits.iter().all(c => c.is_ascii_digit()))
}
