///|
fn test_runtime(lock_timeout~ : Int32 = 3600) -> AgentRuntime {
  AgentRuntime::new({
    base_url: "http://127.0.0.1:8443",
    email: "test@example.com",
    socket_path: "/tmp/test.sock",
    lock_timeout,
    accept_interval_ms: 20,
  })
}

///|
fn test_session(rt : AgentRuntime) -> VaultSession raise {
  let user_key : @vault.KeySet = {
    enc_key: Bytes::make(32, b'\x01'),
    mac_key: Bytes::make(32, b'\x02'),
  }
  let encrypted_private = @encstring.encrypt_symmetric(
    user_key.enc_key,
    user_key.mac_key,
    Bytes::make(16, b'\x03'),
    b"test account private key",
  )
  let profile : @api.SyncProfile = {
    key: "protected-key",
    private_key: encrypted_private.serialize(),
    organizations: [],
  }
  let snapshot : @api.SyncData = {
    profile,
    cipher_entries: [],
    raw: Json::null(),
  }
  let vault_keys = @vault.unlock_with_user_key(user_key, profile.private_key, [])
  let cache : TouchIdCache = {
    version: 2,
    wrapped_kek: "fixture wrapped key",
    envelope: "fixture ciphertext",
    binding: "fixture binding",
    marker: "fixture marker",
    snapshot_binding: "fixture snapshot binding",
    synced_at: 0L,
  }
  guard prepare_session(snapshot, vault_keys) is Ok((prepared, "ok")) else {
    fail("could not prepare vault session")
  }
  rt.access_token = Some("fixture token")
  rt.touchid_cache = Some(cache)
  rt.activate(prepared)
  guard rt.active is Some(session) else { fail("vault session absent") }
  session
}

///|
async test "daemon: initial state is locked" {
  let rt = test_runtime()
  assert_true(handle_agent_control(rt, "STATUS").has_prefix("locked"))
  assert_eq(handle_agent_control(rt, "LIST"), "ERROR unknown command")
  assert_true(handle_agent_request(rt, b"\x0b") is @msg.Failure)
}

///|
async test "daemon: empty vault session is unlocked" {
  let rt = test_runtime()
  let _ = test_session(rt)
  assert_true(
    handle_agent_control(rt, "STATUS").has_prefix("unlocked 0 keys 0 items"),
  )
  assert_true(handle_agent_request(rt, b"\x0b") is @msg.IdentitiesAnswer([]))
}

///|
async test "daemon: LOCK wipes the sealing key and retains only the offline enrollment" {
  let rt = test_runtime()
  let session = test_session(rt)
  let ssh_key : @keys.SshPrivateKey = Ed25519(
    Bytes::make(32, b'\x04'),
    Bytes::make(32, b'\x05'),
  )
  let encrypted_key = seal_key(session.sealing_key, ssh_key, "fixture")
  let _ = unseal_key(session.sealing_key, encrypted_key)
  assert_eq(handle_agent_control(rt, "LOCK"), "ok")
  assert_true(
    handle_agent_control(rt, "STATUS").has_prefix("locked; server: logged in"),
  )
  assert_true(handle_agent_request(rt, b"\x0b") is @msg.Failure)
  assert_true(rt.touchid_cache is Some(_))
  let old_key_failed = try {
    let _ = unseal_key(session.sealing_key, encrypted_key)
    false
  } catch {
    AuthFailed => true
    _ => false
  }
  assert_true(old_key_failed)
  assert_eq(handle_agent_control(rt, "TOUCHID_REMOVE"), "ok")
  assert_true(rt.touchid_cache is None)
}

///|
async test "daemon: timeout preserves the offline enrollment" {
  let rt = test_runtime(lock_timeout=1)
  let session = test_session(rt)
  rt.check_timeout_at(session.unlocked_at + 1000L)
  assert_true(rt.active is Some(_))
  rt.check_timeout_at(session.unlocked_at + 1001L)
  assert_true(rt.active is None)
  assert_true(rt.touchid_cache is Some(_))
  // A request after waking from sleep can precede the next timer tick.
  let expired = test_session(rt)
  rt.active = Some({ ..expired, unlocked_at: 0L, })
  assert_true(handle_agent_control(rt, "STATUS").has_prefix("locked;"))
}

///|
test "daemon: lists and signs with sealed vault keys only when policy allows" {
  let rt = test_runtime()
  let session = test_session(rt)
  let seed = @hex.decode(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  )
  let public = @hex.decode(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  )
  let key = seal_key(
    session.sealing_key,
    @keys.Ed25519(seed, public),
    "fixture",
  )
  session.ssh_keys.push(key)
  guard handle_agent_request(rt, b"\x0b") is @msg.IdentitiesAnswer(entries) else {
    fail("missing vault identities")
  }
  assert_eq(entries, [(key.blob, "fixture")])
  assert_true(handle_agent_request(rt, b"\x1d") is @msg.Failure)
  assert_true(handle_agent_request(rt, b"") is @msg.Failure)
  assert_true(
    handle_agent_request(rt, test_sign_request(b"unknown")) is @msg.Failure,
  )
  let request = test_sign_request(key.blob)
  assert_true(handle_agent_request(rt, request) is @msg.Failure)
  assert_eq(rt.audit.events[rt.audit.events.length() - 1].result, "denied")
  rt.policy.allow("*", "sign")
  guard handle_agent_request(rt, request) is @msg.SignResponse(signature) else {
    fail("vault signing failed")
  }
  assert_eq(signature, @keys.sign_ed25519(seed, b"fixture message"))
  let event = rt.audit.events[rt.audit.events.length() - 1]
  assert_eq(event.action, "sign")
  assert_eq(event.approval, "auto")
  assert_eq(event.result, "ok")
  rt.active = Some({ ..session, unlocked_at: 0L, })
  assert_true(handle_agent_request(rt, request) is @msg.Failure)
  assert_true(rt.active is None)
}

///|
test "daemon: policy denial precedes unseal and the audit distinguishes the two" {
  let rt = test_runtime()
  let session = test_session(rt)
  let other = SessionKeys::generate()
  defer other.wipe()
  let key = seal_key(
    other,
    @keys.Ed25519(Bytes::make(32, 1), Bytes::make(32, 2)),
    "fixture",
  )
  session.ssh_keys.push(key)
  let request = test_sign_request(key.blob)
  assert_true(handle_agent_request(rt, request) is @msg.Failure)
  assert_true(rt.audit.events.last() is Some({ result: "denied", .. }))
  rt.policy.allow(key.public.fingerprint(), "sign")
  assert_true(handle_agent_request(rt, request) is @msg.Failure)
  assert_true(rt.audit.events.last() is Some({ result: "unseal-failed", .. }))
}

///|
fn test_sign_request(key_blob : Bytes) -> Bytes {
  let wire = @wire.WireBuf::new()
  wire.write_byte(13)
  wire.write_string(key_blob)
  wire.write_string(b"fixture message")
  wire.write_u32(0U)
  wire.bytes()
}

///|
test "daemon: an unreadable SSH entry does not hide valid keys or expose entry contents" {
  let rt = test_runtime()
  let session = test_session(rt)
  let user = session.vault_keys.user_key
  let (public, encrypted) = @keys.generate_vault_ed25519(
    user.enc_key,
    user.mac_key,
  )
  let sync = full_sync({
    "profile": {
      "key": session.snapshot.profile.key,
      "privateKey": session.snapshot.profile.private_key,
    },
    "ciphers": [
      { "id": "missing", "name": "fixture", "type": 5 },
      {
        "id": "valid",
        "name": "fixture",
        "type": 5,
        "sshKey": { "privateKey": encrypted.serialize() },
      },
      {
        "id": "broken",
        "name": "fixture",
        "type": 5,
        "sshKey": { "privateKey": "not-an-encstring" },
      },
      { "id": "note", "name": "fixture", "type": 2 },
    ],
  })
  let (keys, message) = prepare_ssh_keys(
    sync,
    session.vault_keys,
    session.sealing_key,
  )
  assert_eq(keys.length(), 1)
  assert_true(keys[0].blob == public.to_blob())
  assert_eq(
    message, "ok\nwarning: missing: no private key\nwarning: broken: decryption failed",
  )
  // Removing a note from the local snapshot must not decrypt and reseal SSH keys.
  let fresh = { ..session, snapshot: sync, ssh_keys: keys, }
  rt.touchid_cache = None
  rt.active = Some(fresh)
  assert_true(retire_cached_item(rt, fresh, "note"))
  guard rt.active is Some(pruned) else { fail("lost session") }
  assert_true(physical_equal(pruned.ssh_keys[0], keys[0]))
  assert_true(retire_cached_item(rt, pruned, "valid"))
  assert_true(handle_agent_request(rt, b"\x0b") is @msg.IdentitiesAnswer([]))
}

///|
test "daemon: online SYNC refreshes the snapshot without replacing the seal key or deadline" {
  let rt = test_runtime()
  let previous = test_session(rt)
  rt.touchid_cache = None
  let next : @api.SyncData = {
    profile: previous.snapshot.profile,
    cipher_entries: [],
    raw: Json::null(),
  }
  assert_eq(publish_sync(rt, previous, next), Ok("ok"))
  guard rt.active is Some(current) else { fail("missing session after sync") }
  assert_true(physical_equal(current.snapshot, next))
  assert_true(physical_equal(current.sealing_key, previous.sealing_key))
  assert_eq(current.unlocked_at, previous.unlocked_at)
  assert_eq(publish_sync(rt, previous, next), Err("session changed"))
}

///|
test "daemon: stale online SYNC cannot publish into an offline re-unlock of the same snapshot" {
  let rt = test_runtime()
  let online = test_session(rt)
  rt.lock()
  guard prepare_session(online.snapshot, online.vault_keys)
    is Ok((prepared, "ok")) else {
    fail("could not prepare offline session")
  }
  rt.activate(prepared)
  guard rt.active is Some(offline) else { fail("missing offline session") }
  let sync = {
    ..online.snapshot,
    profile: { ..online.snapshot.profile, key: "rotated", },
  }
  assert_eq(publish_sync(rt, online, sync), Err("session changed"))
  assert_true(rt.touchid_cache is Some(_))
  assert_true(
    rt.active is Some(current) &&
    physical_equal(current.sealing_key, offline.sealing_key),
  )
}

///|
test "daemon: SYNC with a rotated protected key locks and forgets the enrollment" {
  let rt = test_runtime()
  let session = test_session(rt)
  let sync = {
    ..session.snapshot,
    profile: { ..session.snapshot.profile, key: "rotated", },
  }
  assert_eq(
    publish_sync(rt, session, sync),
    Err("protected key changed; password unlock required"),
  )
  assert_true(rt.active is None)
  assert_true(rt.touchid_cache is None)
}

///|
async test "daemon: unknown command" {
  let rt = test_runtime()
  assert_eq(handle_agent_control(rt, "FROBNICATE"), "ERROR unknown command")
}

///|
async test "daemon: PING responds pong" {
  let rt = test_runtime()
  assert_eq(handle_agent_control(rt, "PING"), "pong")
}
