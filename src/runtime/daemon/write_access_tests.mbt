///|
async test "control: mutations require a full vault and online login before parsing user data" {
  let rt = test_runtime()
  for verb in ["WRITE", "WRITE_RESOLVE"] {
    assert_eq(
      handle_agent_control(rt, verb + " {}"),
      "ERROR write: vault locked",
    )
  }
  let session = test_session(rt)
  rt.active = Some({ ..session, ssh_only: true, })
  assert_eq(
    handle_agent_control(rt, "WRITE {}"),
    "ERROR write: full vault unlock required",
  )
  rt.active = Some(session)
  rt.access_token = None
  assert_eq(
    handle_agent_control(rt, "WRITE {}"),
    "ERROR write: run mbw login first",
  )
}

///|
test "write validation distinguishes login, note, resolution and confirmed changes" {
  let login : Json = {
    "op": "add",
    "name": "n",
    "type": 1,
    "user": "alice",
    "uris": ["a", "b"],
  }
  let note : Json = {
    "op": "add",
    "name": "n",
    "type": 2,
    "notes": "",
    "uris": [],
  }
  assert_true(valid_write(login, false) && valid_write(note, false))
  assert_false(valid_write(login, true) || valid_write(note, true))
  assert_false(
    valid_write({ "op": "add", "name": "n", "type": 2, "user": "alice" }, false),
  )
  assert_false(
    valid_write({ "op": "add", "name": "n", "type": 2, "uris": ["a"] }, false),
  )
  for op in ["edit", "remove"] {
    let req : Map[String, Json] = { "name": "n", "op": op }
    assert_true(valid_write(Json::object(req), true))
    assert_false(valid_write(Json::object(req), false))
    req["id"] = "id"
    req["revisionDate"] = "revision"
    req["type"] = 1
    assert_true(valid_write(Json::object(req), false))
    req["notes"] = ""
    assert_eq(valid_write(Json::object(req), false), op == "edit")
    assert_false(valid_write(Json::object(req), true))
  }
}

///|
async test "control: invalid mutation never reaches the server or reflects supplied values" {
  let rt = test_runtime()
  let _ = test_session(rt)
  let metadata : Map[String, Json] = {
    "op": "add",
    "type": 5,
    "name": "n",
    "folder": "keys",
    "ignorecase": false,
  }
  assert_true(valid_write(Json::object(metadata), false))
  assert_false(valid_write(Json::object(metadata), true))
  for
    field in [
      "privateKey", "publicKey", "keyFingerprint", "sshKey", "key", "user", "uris",
      "password", "notes", "token", "login",
    ] {
    let supplied = metadata.copy()
    supplied[field] = Json::string("test-sensitive-value")
    assert_eq(
      handle_agent_control(rt, "WRITE " + Json::object(supplied).stringify()),
      "ERROR write: invalid request",
    )
  }
  for
    request in [
      "not JSON", "{}", "{\"op\":\"test-sensitive-value\"}", "{\"op\":\"add\",\"name\":\"n\",\"type\":6}",
      "{\"op\":\"remove\",\"name\":\"n\"}",
    ] {
    assert_eq(
      handle_agent_control(rt, "WRITE " + request),
      "ERROR write: invalid request",
    )
  }
}
