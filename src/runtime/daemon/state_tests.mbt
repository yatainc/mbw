///| Daemon state machine + control command tests.

///| H-2 fix: migrated from handle_control_command (deleted) to

///|
/// handle_agent_control via AgentRuntime.
fn test_config() -> @config.Config {
  {
    base_url: "http://127.0.0.1:8443",
    email: "test@example.com",
    socket_path: "/tmp/test.sock",
    lock_timeout: 3600,
    accept_interval_ms: 20,
  }
}

///|
fn test_runtime() -> AgentRuntime {
  AgentRuntime::new(test_config())
}

///|
async test "daemon: initial state is locked" {
  let rt = test_runtime()
  assert_eq(rt.daemon.locked, true)
  let resp = handle_agent_control(rt, "STATUS")
  assert_eq(resp, "locked")
}

///|
async test "daemon: unlock makes keys available" {
  let rt = test_runtime()
  rt.daemon.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  assert_eq(rt.daemon.locked, false)
  let resp = handle_agent_control(rt, "STATUS")
  assert_eq(resp, "unlocked 0 keys 0 items")
  assert_eq(rt.daemon.ssh_keys.length(), 0)
}

///|
async test "daemon: lock wipes keys" {
  let rt = test_runtime()
  rt.daemon.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  assert_eq(rt.daemon.locked, false)
  AgentRuntime::lock(rt)
  assert_eq(rt.daemon.locked, true)
  assert_eq(rt.daemon.vault_keys is None, true)
  assert_eq(rt.daemon.ssh_keys.length(), 0)
  assert_eq(rt.sync is None, true)
  assert_eq(rt.token is None, true)
  assert_eq(rt.session is None, true)
  let resp = handle_agent_control(rt, "STATUS")
  assert_eq(resp, "locked")
}

///|
async test "daemon: timeout locks vault" {
  let rt = test_runtime()
  rt.daemon.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  // timeout=0 means "never auto-lock", so this lock_timeout is safe
  assert_eq(rt.daemon.locked, false)
  // Simulate: unlock_at in the past → check_timeout locks
  rt.daemon.unlocked_at = 0
  AgentRuntime::check_timeout(rt)
  assert_eq(rt.daemon.locked, true)
}

///|
async test "daemon: LIST when locked" {
  let rt = test_runtime()
  let resp = handle_agent_control(rt, "LIST")
  assert_eq(resp, "ERROR locked")
}

///|
async test "daemon: LIST with no keys" {
  let rt = test_runtime()
  rt.daemon.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  let resp = handle_agent_control(rt, "LIST")
  assert_eq(resp, "no keys")
}

///|
async test "daemon: LOCK via control" {
  let rt = test_runtime()
  rt.daemon.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  assert_eq(rt.daemon.locked, false)
  let resp = handle_agent_control(rt, "LOCK")
  assert_eq(resp, "ok")
  assert_eq(rt.daemon.locked, true)
}

///|
async test "daemon: unknown command" {
  let rt = test_runtime()
  let resp = handle_agent_control(rt, "FROBNICATE")
  assert_eq(resp, "ERROR unknown command: FROBNICATE")
}

///|
async test "daemon: PING responds pong" {
  let rt = test_runtime()
  let resp = handle_agent_control(rt, "PING")
  assert_eq(resp, "pong")
}
