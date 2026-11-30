///|
/// Daemon state machine + control command tests.
test "daemon: initial state is locked" {
  let st = DaemonState::new(3600)
  assert_eq(st.locked, true)
  assert_eq(handle_control_command(st, "STATUS"), "locked")
}

///|
test "daemon: unlock makes keys available" {
  let st = DaemonState::new(3600)
  st.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  assert_eq(st.locked, false)
  assert_eq(handle_control_command(st, "STATUS"), "unlocked 0 keys")
  assert_eq(st.ssh_keys.length(), 0)
}

///|
test "daemon: lock wipes keys" {
  let st = DaemonState::new(3600)
  st.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  st.lock()
  assert_eq(st.locked, true)
  assert_eq(st.vault_keys is None, true)
  assert_eq(st.ssh_keys.length(), 0)
  assert_eq(handle_control_command(st, "STATUS"), "locked")
}

///|
test "daemon: lock timeout (0 = never)" {
  let st = DaemonState::new(0)
  st.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  st.unlocked_at = 0
  st.check_timeout()
  assert_eq(st.locked, false)
}

///|
test "daemon: lock timeout (expired)" {
  let st = DaemonState::new(100)
  st.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  st.unlocked_at = 0
  st.check_timeout()
  assert_eq(st.locked, true)
}

///|
test "daemon: LIST when locked is an error" {
  let st = DaemonState::new(3600)
  assert_eq(handle_control_command(st, "LIST"), "ERROR locked")
}

///|
test "daemon: LIST when unlocked with no keys" {
  let st = DaemonState::new(3600)
  st.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  assert_eq(handle_control_command(st, "LIST"), "no keys")
}

///|
test "daemon: LOCK command" {
  let st = DaemonState::new(3600)
  st.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  assert_eq(handle_control_command(st, "LOCK"), "ok")
  assert_eq(st.locked, true)
}

///|
test "daemon: unknown command" {
  let st = DaemonState::new(3600)
  let resp = handle_control_command(st, "FROBNICATE")
  assert_eq(resp.contains("ERROR"), true)
  assert_eq(resp.contains("unknown command"), true)
}

///|
test "daemon: audit events recorded" {
  let st = DaemonState::new(3600)
  st.unlock(
    {
      user_key: { enc_key: b"", mac_key: b"", },
      private_key: b"",
      org_keys: Map([]),
    },
    [],
  )
  st.lock()
  assert_eq(st.audit.events.length(), 2) // unlock + lock
  let unlock_ev = st.audit.events[0]
  assert_eq(unlock_ev.action, "unlock")
  let lock_ev = st.audit.events[1]
  assert_eq(lock_ev.action, "lock")
}
