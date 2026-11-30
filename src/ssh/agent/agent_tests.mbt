///| M9: Agent dispatcher unit tests (previously 0 tests).

///|
/// A real ed25519 private key for testing (generated 2026-11-29).
const TEST_ED25519_KEY : String = "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
  "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n" +
  "QyNTUxOQAAACDD54T5wyQYmCeFuV26As/ZQw4kGLNiPE8c+1CF2ALPfgAAAJAF/WxJBf1s\n" +
  "SQAAAAtzc2gtZWQyNTUxOQAAACDD54T5wyQYmCeFuV26As/ZQw4kGLNiPE8c+1CF2ALPfg\n" +
  "AAAEC8VCSf9h2Sx12DYp0LMC6jNhdCO3kH3HoxEMeYYt1PLMPnhPnDJBiYJ4W5XboCz9lD\n" +
  "DiQYs2I8Txz7UIXYAs9+AAAACmFnZW50LXRlc3QBAgM=\n" +
  "-----END OPENSSH PRIVATE KEY-----\n"

///|
fn test_store() -> AgentKeyStore {
  let store = AgentKeyStore::new()
  store.add_openssh(TEST_ED25519_KEY, "test-key") catch {
    _ => ()
  }
  store
}

///|
test "handle_request: REQUEST_IDENTITIES returns the key" {
  let store = test_store()
  let resp = handle_request(store, b"\x0b")
  match resp {
    IdentitiesAnswer(keys) => {
      assert_eq(keys.length(), 1)
      assert_eq(keys[0].1, "test-key")
    }
    _ => fail("expected IdentitiesAnswer")
  }
}

///|
test "handle_request: unknown type returns FAILURE" {
  let store = test_store()
  let resp = handle_request(store, b"\x1d")
  assert_eq(resp is Failure, true)
}

///|
test "handle_request: empty body returns FAILURE" {
  let store = test_store()
  let resp = handle_request(store, b"")
  assert_eq(resp is Failure, true)
}

///|
test "handle_request: SignRequest with unknown key returns FAILURE" {
  let store = test_store()
  let w = @wire.WireBuf::new()
  w.write_byte(13)
  w.write_string(b"unknown-blob")
  w.write_string(b"data")
  w.write_u32(2U)
  let resp = handle_request(store, w.bytes())
  assert_eq(resp is Failure, true)
}

///|
test "handle_request: SignRequest with valid key returns signature" {
  let store = test_store()
  // Get the key blob
  let keys = store.identities()
  let key_blob = keys[0].0
  let w = @wire.WireBuf::new()
  w.write_byte(13)
  w.write_string(key_blob)
  w.write_string(b"test-data")
  w.write_u32(0U) // ed25519 doesn't need flags
  let resp = handle_request(store, w.bytes())
  match resp {
    SignResponse(sig) => assert_eq(sig.length() > 0, true)
    _ => fail("expected SignResponse")
  }
}

///|
test "handle_request_with_policy: auto-approve sign with audit" {
  @policy.reset_request_counter()
  let store = test_store()
  let policy = @policy.Policy::new()
  policy.allow("*", "sign") // auto-approve all signs
  let audit = @policy.AuditLog::new()

  // Get the key blob
  let keys = store.identities()
  let key_blob = keys[0].0

  let w = @wire.WireBuf::new()
  w.write_byte(13)
  w.write_string(key_blob)
  w.write_string(b"policy-test-data")
  w.write_u32(0U)

  let resp = handle_request_with_policy(store, policy, audit, w.bytes())
  match resp {
    SignResponse(sig) => {
      assert_eq(sig.length() > 0, true)
      // Verify the audit log has the sign record
      assert_eq(audit.events.length(), 1)
      let ev = audit.events[0]
      assert_eq(ev.action, "sign")
      assert_eq(ev.approval, "auto")
      assert_eq(ev.result, "ok")
    }
    _ => fail("expected SignResponse")
  }
}

///|
test "handle_request_with_policy: deny without matching policy" {
  @policy.reset_request_counter()
  let store = test_store()
  let policy = @policy.Policy::new() // empty — no rules
  let audit = @policy.AuditLog::new()

  let keys = store.identities()
  let key_blob = keys[0].0

  let w = @wire.WireBuf::new()
  w.write_byte(13)
  w.write_string(key_blob)
  w.write_string(b"denied-data")
  w.write_u32(0U)

  let resp = handle_request_with_policy(store, policy, audit, w.bytes())
  assert_eq(resp is Failure, true)
  // Audit should record the denial
  assert_eq(audit.events.length(), 1)
  let ev = audit.events[0]
  assert_eq(ev.action, "sign")
  assert_eq(ev.result, "denied")
}
