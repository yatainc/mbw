///|
/// Exercise the real parser, not a manually constructed error (AGENTS.md §5).
test "config errors do not echo URL credentials" {
  let rejected = try {
    ignore(
      parse_config({
        "base_url": "https://user:fixture-secret@vault.example.com",
        "email": "fixture@example.com",
      }),
    )
    false
  } catch {
    BadConfig(message) => !message.contains("fixture-secret")
  }
  assert_true(rejected)
}

///|
test "config errors do not echo the value of an invalid numeric setting" {
  let rejected = try {
    ignore(
      parse_config({
        "base_url": "https://vault.example.com",
        "email": "fixture@example.com",
        "lock_timeout": "fixture-secret",
      }),
    )
    false
  } catch {
    BadConfig(message) => message == "expected integer: lock_timeout"
  }
  assert_true(rejected)
}

///|
test "config locks after an hour by default" {
  let config = parse_config({
    "base_url": "https://vault.example.com",
    "email": "fixture@example.com",
  })
  assert_eq(config.lock_timeout, 3600)
}
