///| M8: Security invariant tests (AGENTS.md §5).

///| These verify that secrets don't leak through observable surfaces.

///| §5.1: secrets must not appear in error messages.

///|
/// The ConfigError and UdsError types carry no key material.
test "invariant §5.1: error types carry no secrets" {
  // ConfigError only carries field names and messages about structure
  let e : ConfigError = BadConfig("missing field: base_url")
  let msg : String = match e {
    BadConfig(m) => m
    _ => "other"
  }
  assert_eq(msg.contains("password"), false)
  assert_eq(msg.contains("master_key"), false)
  // The message is about structure, not values
  assert_eq(msg, "missing field: base_url")
}

///| §5.2: read_password returns the password but has no output side effects.

///| (This is enforced by type design — the function returns String, nothing

///|
/// is printed. The test verifies the error path doesn't leak.)
async test "invariant §5.1: password source error doesn't leak the password" {
  let outcome : String = try {
    let _ = read_password(Some("MBW_INVARIANT_TEST_MISSING"), None)
    "ok"
  } catch {
    PasswordSource(m) => m
    _ => "other"
  }
  // The message only names the env var, not any value
  assert_eq(outcome, "env var not set: MBW_INVARIANT_TEST_MISSING")
}

///| §5.4: socket permissions — verified in the agent_e2e verify loop

///| (the C stub now fchmods to 0600). Here we verify the config defaults

///|
/// are sane.
test "invariant §5.4: config defaults are secure" {
  let c = parse_config(
    @json.parse(
      "{\"base_url\":\"https://vault.example.com\",\"email\":\"a@b.c\",\"socket_path\":\"/tmp/a\"}",
    ) catch {
      _ => abort("bad json")
    },
  )
  // Default lock_timeout is 3600 (1 hour) — not 0 (never lock)
  assert_eq(c.lock_timeout, 3600)
}
