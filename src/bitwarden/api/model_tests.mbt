///| API model tests with handcrafted JSON fixtures (rbw-shaped, both

///|
/// PascalCase and camelCase forms).
fn parse_ok(s : String) -> Json {
  @json.parse(s) catch {
    _ => abort("bad fixture json")
  }
}

///|
test "prelogin: PascalCase and camelCase, argon2id" {
  let a = parse_prelogin(
    parse_ok(
      "{\"Kdf\":1,\"KdfIterations\":3,\"KdfMemory\":64,\"KdfParallelism\":4}",
    ),
  )
  assert_eq(a.kdf, 1)
  assert_eq(a.kdf_iterations, 3)
  assert_eq(a.kdf_memory is Some(64), true)
  assert_eq(a.kdf_parallelism is Some(4), true)
  let b = parse_prelogin(parse_ok("{\"kdf\":0,\"kdfIterations\":600000}"))
  assert_eq(b.kdf, 0)
  assert_eq(b.kdf_iterations, 600000)
  assert_eq(b.kdf_memory is None, true)
  assert_eq(b.kdf_parallelism is None, true)
}

///|
test "prelogin: unknown kdf rejected" {
  let outcome : String = try {
    let _ = parse_prelogin(parse_ok("{\"Kdf\":9,\"KdfIterations\":1}"))
    "ok"
  } catch {
    Unsupported(_) => "unsupported"
    _ => "other"
  }
  assert_eq(outcome, "unsupported")
}

///|
test "token response" {
  let t = parse_token(
    parse_ok(
      "{\"access_token\":\"AT\",\"refresh_token\":\"RT\",\"Key\":\"2.aa|bb|cc\"}",
    ),
  )
  assert_eq(t.access_token, "AT")
  assert_eq(t.refresh_token, "RT")
  assert_eq(t.key, "2.aa|bb|cc")
}

///|
test "sync: profile + one ssh key entry, mixed case" {
  let fixture : String = "{" +
    "\"profile\":{" +
    "\"key\":\"2.p|q|r\"," +
    "\"privateKey\":\"2.s|t|u\"," +
    "\"organizations\":[{\"Id\":\"org-1\",\"key\":\"4.zz\"}]" +
    "}," +
    "\"Ciphers\":[" +
    "{\"Id\":\"cipher-1\",\"Type\":5,\"Name\":\"2.xx|yy|zz\"," +
    "\"sshKey\":{" +
    "\"privateKey\":\"2.pk1|pk2|pk3\"," +
    "\"publicKey\":\"2.pub1|pub2|pub3\"," +
    "\"keyFingerprint\":\"2.fp1|fp2|fp3\"}," +
    "\"Key\":\"2.ik|ik|ik\"}," +
    "{\"Id\":\"cipher-2\",\"Name\":\"deleted one\"," +
    "\"sshKey\":{\"privateKey\":\"x\"}," +
    "\"deletedDate\":\"2026-11-01T00:00:00Z\"}," +
    "{\"Id\":\"cipher-3\",\"Name\":\"login item (skipped)\"," +
    "\"login\":{\"username\":\"u\"}}" +
    "]," +
    "\"Folders\":[]}"
  let j = parse_ok(fixture)
  let data = parse_sync(j)
  assert_true(
    data.raw is { "ciphers": Array([_, _, _]), "folders": Array([]), .. },
  )
  let serialized = ToJson::to_json(data)
  assert_false(serialized.stringify().contains("deleted one"))
  let restored : SyncData = @json.from_json(serialized)
  assert_true(restored.raw is Null)
  assert_eq(restored.cipher_entries.length(), 1)
  assert_eq(data.profile.key, "2.p|q|r")
  assert_eq(data.profile.private_key, "2.s|t|u")
  assert_eq(data.profile.organizations.length(), 1)
  match data.profile.organizations[0] {
    ("org-1", k) => assert_eq(k, "4.zz")
    _ => fail("unexpected org")
  }
  assert_eq(data.cipher_entries.length(), 1)
  let e = data.cipher_entries[0]
  assert_eq(e.id, "cipher-1")
  assert_eq(e.cipher_type, 5)
  assert_eq(e.name, "2.xx|yy|zz")
  assert_eq(e.organization_id is None, true)
  assert_eq(e.key is Some("2.ik|ik|ik"), true)
  assert_eq(e.ssh_private_key is Some("2.pk1|pk2|pk3"), true)
  assert_eq(e.ssh_public_key is Some("2.pub1|pub2|pub3"), true)
  assert_eq(e.ssh_fingerprint is Some("2.fp1|fp2|fp3"), true)
}

///|
test "sync: null deletion dates are live; missing nested fields stay absent" {
  let data = parse_sync({
    "Profile": { "Key": "k", "PrivateKey": "p" },
    "ciphers": [
      {
        "Id": "today",
        "name": "n",
        "Type": 1,
        "DeletedDate": null,
        "Login": { "Username": "u", "password": "p", "Totp": "t" },
      },
      { "id": "trash", "type": 2, "deletedDate": "2025-01-01T00:00:00Z" },
      { "id": "note", "type": 2, "name": "n", "Notes": "text" },
    ],
  })
  assert_true(
    data.cipher_entries[:]
    is [
      {
        id: "today",
        login_username: Some("u"),
        login_password: Some("p"),
        login_totp: Some("t"),
        ssh_private_key: None,
        ..
      },
      { id: "note", note: Some("text"), login_username: None, .. },
    ],
  )
}

///|
test "sync: missing profile key is an error" {
  let outcome : String = try {
    let _ = parse_sync(parse_ok("{\"profile\": {}, \"Ciphers\": []}"))
    "ok"
  } catch {
    MissingField(f) => "missing:\{f}"
    _ => "other"
  }
  assert_eq(outcome, "missing:Profile.Key")
}

///|
test "sync: org cipher entry carries organizationId" {
  let fixture : String = "{" +
    "\"Profile\":{\"Key\":\"k\",\"PrivateKey\":\"p\",\"Organizations\":[]}," +
    "\"ciphers\":[{" +
    "\"id\":\"c1\",\"name\":\"n\",\"type\":5,\"organizationId\":\"org-9\"," +
    "\"sshKey\":{\"privateKey\":\"x\"}}]}"
  let j = parse_ok(fixture)
  let data = parse_sync(j)
  assert_eq(data.cipher_entries[0].organization_id is Some("org-9"), true)
}
