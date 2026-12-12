///|
fn fixture_raw(session : VaultSession) -> Json {
  {
    "profile": {
      "key": session.snapshot.profile.key,
      "privateKey": session.snapshot.profile.private_key,
      "futureProfileField": "retained",
    },
    "folders": [{ "id": "folder-fixture" }],
    "ciphers": [],
    "futureSyncField": {
      "fixture": true,
      "nested": [session.snapshot.profile.key],
    },
  }
}

///|
test "v2 envelope retains full raw snapshot and authenticates binding and credentials" {
  let rt = test_runtime()
  let session = test_session(rt)
  rt.refresh_token = Some("protected refresh")
  rt.remembered = Some("protected remembered")
  let raw = fixture_raw(session)
  let sync = full_sync(raw)
  let kek = Bytes::make(64, b'\x33')
  let cache = seal_cache(
    rt,
    "scope",
    kek,
    "wrapped",
    sync,
    session.vault_keys.user_key,
    90L,
  )
  let serialized = ToJson::to_json(cache).stringify()
  for
    secret in [
      "folder-fixture",
      "futureProfileField",
      "futureSyncField",
      "protected refresh",
      "protected remembered",
      "protected-key",
      rt.config.email,
      @base64.encode(kek),
    ] {
    assert_false(serialized.contains(secret))
  }
  let (content, restored, vault) = open_cache(rt, "scope", cache, kek)
  assert_eq(content.refresh, rt.refresh_token)
  assert_eq(content.remembered, rt.remembered)
  assert_false(ToJson::to_json(content).stringify().contains("protected-key"))
  assert_false(ToJson::to_json(content).stringify().contains("fixture token"))
  assert_eq(restored.raw, cache_snapshot(sync))
  assert_true(
    restored.raw
    is {
      "futureSyncField": { "fixture": True, .. },
      "profile": { "futureProfileField": String("retained"), .. },
      ..
    },
  )
  assert_eq(restored.profile.key, protected_key_marker(sync.profile.key))
  assert_eq(vault.user_key.enc_key, session.vault_keys.user_key.enc_key)
  assert_true(raw is { "profile": { "key": String("protected-key"), .. }, .. })
  fn rejected(
    runtime : AgentRuntime,
    scope : String,
    altered : TouchIdCache,
    key : Bytes,
  ) -> Bool {
    try {
      ignore(open_cache(runtime, scope, altered, key))
      false
    } catch {
      _ => true
    }
  }
  assert_true(rejected(rt, "other", cache, kek))
  assert_true(rejected(rt, "scope", cache, Bytes::make(64, b'\x44')))
  assert_true(rejected(rt, "scope", { ..cache, version: 1, }, kek))
  assert_true(rejected(rt, "scope", { ..cache, synced_at: 0L, }, kek))
  assert_true(rejected(rt, "scope", { ..cache, marker: "replaced", }, kek))
  let enc = @encstring.EncString::parse(cache.envelope)
  guard enc is Symmetric(cipher) else { fail("wrong fixture") }
  let tampered = @encstring.Symmetric({
    ..cipher,
    mac: Some(Bytes::make(32, b'\x00')),
  }).serialize()
  assert_true(rejected(rt, "scope", { ..cache, envelope: tampered, }, kek))
  let other = AgentRuntime::new({ ..rt.config, email: "other@example.org", })
  assert_true(
    rejected(other, "scope", { ..cache, binding: other.binding("scope"), }, kek),
  )
}
