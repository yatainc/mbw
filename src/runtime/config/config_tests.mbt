///|
/// Config + password source tests.
fn parse_ok(s : String) -> @json.Json {
  @json.parse(s) catch {
    _ => abort("bad fixture json")
  }
}

///|
test "config: parse full" {
  let c = parse_config(
    parse_ok(
      "{\"base_url\":\"http://127.0.0.1:8443\",\"email\":\"a@b.c\",\"socket_path\":\"/tmp/a.sock\",\"lock_timeout\":600,\"accept_interval_ms\":50}",
    ),
  )
  assert_eq(c.base_url, "http://127.0.0.1:8443")
  assert_eq(c.email, "a@b.c")
  assert_eq(c.socket_path, "/tmp/a.sock")
  assert_eq(c.lock_timeout, 600)
  assert_eq(c.accept_interval_ms, 50)
}

///|
test "config: defaults applied" {
  let c = parse_config(
    parse_ok(
      "{\"base_url\":\"https://vault.example.com\",\"email\":\"a@b.c\",\"socket_path\":\"/tmp/a\"}",
    ),
  )
  assert_eq(c.lock_timeout, 3600)
  assert_eq(c.accept_interval_ms, 20)
}

///|
test "config: apply timing defaults only to omitted fields" {
  let fields : Map[String, Json] = {
    "base_url": "https://vault.example.com",
    "email": "test@example.com",
    "lock_timeout": 0,
  }
  assert_eq(parse_config(Json::object(fields)).lock_timeout, 0)
  for
    (key, value) in [
      ("lock_timeout", Json::string("60")),
      ("lock_timeout", Json::number(0.5)),
      ("lock_timeout", Json::number(-1)),
      ("accept_interval_ms", Json::number(0)),
    ] {
    fields[key] = value
    assert_true(
      (Some(parse_config(Json::object(fields))) catch { _ => None }) is None,
    )
    fields.remove(key)
  }
}

///|
test "config: an SSH socket path must name an absolute file or use the default" {
  let settings : Map[String, Json] = {
    "base_url": "https://vault.example.com",
    "email": "fixture@example.com",
    "socket_path": "",
  }
  assert_eq(parse_config(Json::object(settings)).socket_path, "")
  for
    path in [
      Json::string("~/.config/mbw/agent.sock"),
      Json::string("/tmp/mbw/"),
      Json::boolean(false),
    ] {
    settings["socket_path"] = path
    assert_true(
      (Some(parse_config(Json::object(settings))) catch { _ => None }) is None,
    )
  }
}

///|
test "config: missing field is an error" {
  let outcome : String = try {
    let _ = parse_config(parse_ok("{\"email\":\"a@b.c\"}"))
    "ok"
  } catch {
    BadConfig(m) => "bad:\{m}"
    _ => "other"
  }
  assert_eq(outcome, "bad:missing field: base_url")
}

///|
test "config: roundtrip" {
  let c = {
    base_url: "http://127.0.0.1:8443",
    email: "test@example.com",
    socket_path: "/tmp/mbw.sock",
    lock_timeout: 1800,
    accept_interval_ms: 25,
  }
  let j = config_to_json(c)
  assert_eq(j, {
    "base_url": "http://127.0.0.1:8443",
    "email": "test@example.com",
    "socket_path": "/tmp/mbw.sock",
    "lock_timeout": 1800,
    "accept_interval_ms": 25,
  })
  let c2 = parse_config(j)
  assert_eq(c2.base_url, c.base_url)
  assert_eq(c2.email, c.email)
  assert_eq(c2.socket_path, c.socket_path)
  assert_eq(c2.lock_timeout, c.lock_timeout)
  assert_eq(c2.accept_interval_ms, c.accept_interval_ms)
}

///|
async test "password: missing env var is an error" {
  let outcome : String = try {
    let _ = read_password(Some("MBW_TEST_NONEXISTENT_12345"), None)
    "ok"
  } catch {
    PasswordSource(m) => "missing:\{m}"
    _ => "other"
  }
  assert_eq(outcome, "missing:env var not set: MBW_TEST_NONEXISTENT_12345")
}
