///|
fn sel_fixture_keys() -> @vault.VaultKeys {
  {
    user_key: { enc_key: Bytes::make(32, 1), mac_key: Bytes::make(32, 2), },
    private_key: b"",
    org_keys: {},
  }
}

///|
fn sel_enc(s : String) -> Json raise {
  let k = sel_fixture_keys().user_key
  Json::string(
    @encstring.encrypt_symmetric(
      k.enc_key,
      k.mac_key,
      Bytes::make(16, 0),
      @utf8.encode(s),
    ).serialize(),
  )
}

///|
test "exact title and explicit exact filters; no preference for unfiled items" {
  let k = sel_fixture_keys()
  let a : Json = {
    "id": "a",
    "name": sel_enc("gitlab"),
    "login": { "username": sel_enc("alice") },
  }
  let b : Json = { "id": "b", "name": sel_enc("git"), "folderId": "f" }
  let c : Json = {
    "id": "c",
    "name": sel_enc("gitlab"),
    "folderId": "f",
    "login": { "username": sel_enc("alice") },
  }
  let raw : Json = {
    "ciphers": [a, b, c],
    "folders": [{ "id": "f", "name": sel_enc("Work") }],
  }
  assert_eq(write_find_cipher({ "name": "git" }, raw, k), b)
  for
    query in (
      [
        { "name": "gitlab" },
        { "name": "gitl" },
        { "name": "gitlab", "user": "ali" },
        { "name": "gitlab", "folder": "Wor" },
      ] : Array[Json]) {
    assert_true(
      (Some(write_find_cipher(query, raw, k)) catch { _ => None }) is None,
    )
  }
  assert_eq(
    write_find_cipher(
      {
        "name": "GITLAB",
        "user": "ALICE",
        "folder": "WORK",
        "ignorecase": true,
      },
      raw,
      k,
    ),
    c,
  )
  assert_eq(write_find_folder("Work", raw, k), Some("f"))
  assert_eq(write_find_folder("work", raw, k), None)
  assert_eq(
    item_list_metadata(
      {
        "name": "ITL",
        "user": "ALICE",
        "folder": "WORK",
        "category": "login",
        "ignorecase": true,
      },
      raw,
      k,
    ),
    Json::array([item_metadata(c, raw, k)]),
  )
  assert_eq(
    item_list_metadata({ "name": "gitl" }, raw, k),
    Json::array([item_metadata(a, raw, k), item_metadata(c, raw, k)]),
  )
}

///|
test "UUID matches only a live ID satisfying every filter, without opening unrelated items" {
  let k = sel_fixture_keys()
  let uuid = "12345678-1234-1234-1234-1234567890ac"
  let needle : Json = {
    "name": "123456781234123412341234567890AC",
    "folder": "absent",
  }
  let a : Json = {
    "Id": Json::string(uuid),
    "Name": sel_enc("Ångström"),
    "DeletedDate": null,
  }
  let bad : Json = {
    "id": "other",
    "name": sel_enc("other"),
    "organizationId": "missing",
  }
  let raw : Json = { "Ciphers": [a, bad] }
  assert_true(
    (Some(write_find_cipher(needle, raw, k)) catch { _ => None }) is None,
  )
  assert_eq(
    write_find_cipher(
      { "name": Json::string(uuid), "category": "login" },
      raw,
      k,
    ),
    a,
  )
  let query : Json = { "name": "ångström", "ignorecase": true }
  assert_true(
    (Some(write_find_cipher(query, raw, k)) catch { _ => None }) is None,
  )
  assert_eq(write_find_cipher(query, { "ciphers": [a] }, k), a)
  let named : Json = { "id": "other", "name": sel_enc(uuid) }
  let trash : Json = { "id": Json::string(uuid), "deletedDate": "today" }
  assert_true(
    (Some(
      write_find_cipher(
        { "name": Json::string(uuid) },
        { "ciphers": [named, trash] },
        k,
      ),
    ) catch {
      _ => None
    })
    is None,
  )
}

///|
test "rbw tie between unfiled and userless is ambiguous; duplicate live folder names fail" {
  let k = sel_fixture_keys()
  let a : Json = {
    "id": "a",
    "name": sel_enc("same"),
    "login": { "username": sel_enc("user") },
  }
  let b : Json = { "id": "b", "name": sel_enc("same"), "folderId": "f" }
  let folder : Json = { "id": "f", "name": sel_enc("Work") }
  let raw : Json = { "ciphers": [a, b], "folders": [folder] }
  assert_true(
    (Some(write_find_cipher({ "name": "same" }, raw, k)) catch { _ => None })
    is None,
  )
  let duplicate : Json = { "id": "g", "name": sel_enc("Work") }
  let folders : Json = { "folders": [folder, duplicate] }
  assert_true(
    (Some(write_find_folder("Work", folders, k)) catch { _ => None }) is None,
  )
}

///|
test "shared cipher uses its item key, its folder uses the personal key, and omitted URI mode means domain" {
  let keys = sel_fixture_keys()
  let org : @vault.KeySet = {
    enc_key: Bytes::make(32, 3),
    mac_key: Bytes::make(32, 4),
  }
  let item : @vault.KeySet = {
    enc_key: Bytes::make(32, 5),
    mac_key: Bytes::make(32, 6),
  }
  keys.org_keys["org"] = org
  fn encrypt(key : @vault.KeySet, data : Bytes) -> Json raise {
    Json::string(
      @encstring.encrypt_symmetric(
        key.enc_key,
        key.mac_key,
        Bytes::make(16, 0),
        data,
      ).serialize(),
    )
  }
  let cipher : Json = {
    "id": "shared",
    "organizationId": "org",
    "folderId": "f",
    "key": encrypt(org, item.enc_key + item.mac_key),
    "name": encrypt(item, b"site"),
    "login": { "uris": [{ "uri": encrypt(item, b"one.com") }] },
  }
  let raw : Json = {
    "ciphers": [cipher],
    "folders": [{ "id": "f", "name": sel_enc("Work") }],
  }
  assert_eq(
    write_find_cipher(
      { "name": "https://sub.one.com/", "folder": "Work" },
      raw,
      keys,
    ),
    cipher,
  )
}

///|
test "metadata includes every live type and whitelists fields" {
  let k = sel_fixture_keys()
  let ciphers = []
  let expected = []
  for
    i, category in [
      "login", "note", "card", "identity", "ssh-key", "bank-account", "drivers-license",
      "passport", "unknown",
    ] {
    let id = Json::string(i.to_string())
    ciphers.push(
      (
        {
          "Type": Json::number((i + 1).to_double()),
          "Id": id,
          "Name": sel_enc("title"),
          "Login": { "Username": sel_enc("alice"), "Password": "never read" },
          "SshKey": { "PrivateKey": "never read" },
          "Notes": "never read",
        } : Json),
    )
    expected.push(
      (
        {
          "id": id,
          "category": Json::string(category),
          "title": "title",
          "folder": null,
          "username": if i == 0 {
            Json::string("alice")
          } else {
            Json::null()
          },
        } : Json),
    )
  }
  ciphers.push(({ "DeletedDate": "yesterday" } : Json))
  let raw : Json = { "Ciphers": Json::array(ciphers) }
  assert_eq(item_list_metadata({}, raw, k), Json::array(expected))
  assert_eq(
    item_list_metadata({ "category": "card" }, raw, k),
    Json::array([expected[2]]),
  )
  assert_eq(item_metadata(ciphers[4], raw, k), expected[4])
}

///|
test "blank login URI rows neither interrupt selection nor match every URL" {
  let keys = sel_fixture_keys()
  let req : Json = { "name": "https://example.com/" }
  let hit : Json = {
    "id": "a",
    "name": sel_enc("site"),
    "login": { "uris": [{ "uri": sel_enc("example.com") }] },
  }
  for blank in [Json::null(), Json::string(""), sel_enc("")] {
    let other : Json = {
      "id": "b",
      "name": sel_enc("other"),
      "login": { "uris": [{ "uri": blank, "match": 2 }] },
    }
    assert_eq(write_find_cipher(req, { "ciphers": [other, hit] }, keys), hit)
  }
  // A malformed row is not a blank URI: don't silently resolve a different item.
  let bad : Json = {
    "id": "b",
    "name": sel_enc("other"),
    "login": { "uris": ["invalid"] },
  }
  assert_true(
    (Some(write_find_cipher(req, { "ciphers": [bad, hit] }, keys)) catch {
      _ => None
    })
    is None,
  )
}

///|
test "URI and URL-shaped title share the same ambiguity check; userless does not win" {
  let k = sel_fixture_keys()
  let title : Json = { "name": sel_enc("https://example.com/"), "id": "a" }
  let uri : Json = {
    "name": sel_enc("other"),
    "id": "b",
    "login": {
      "username": sel_enc("alice"),
      "uris": [{ "uri": sel_enc("example.com") }],
    },
  }
  let req : Json = { "name": "https://example.com/" }
  assert_eq(write_find_cipher(req, { "ciphers": [title] }, k), title)
  assert_true(
    (Some(write_find_cipher(req, { "ciphers": [title, uri] }, k)) catch {
      _ => None
    })
    is None,
  )
  assert_eq(
    write_find_cipher(
      { "name": "https://example.com/", "user": "alice" },
      { "ciphers": [title, uri] },
      k,
    ),
    uri,
  )
}

///|
test "rbw URI modes: special URL needle, default port, scheme, subdomain, root slash and regex" {
  let cases : Array[(Int32, String, String, Bool)] = [
    (0, "one.com", "https://login.one.com:443/", true),
    (0, "http://one.com", "https://one.com/", false),
    (1, "one.com", "https://login.one.com/", false),
    (1, "one.com:8080", "https://one.com:8080/foo", true),
    (2, "https://one.com/path", "https://one.com/path/2", true),
    (3, "https://one.com", "https://one.com/", true),
    (3, "https://one.com/path", "https://one.com/path/", false),
    (4, "^https://[ab]\\.com/", "https://a.com/x", true),
    (4, "[", "https://a.com/", false),
    (5, "one.com", "https://one.com/", false),
    (0, "one.com", "one.com", false),
  ]
  for (mode, uri, needle, expected) in cases {
    let item : Json = {
      "name": sel_enc("other"),
      "id": "a",
      "login": {
        "uris": [
          { "uri": sel_enc(uri), "match": Json::number(mode.to_double()) },
        ],
      },
    }
    let result = Some(
      write_find_cipher(
        { "name": Json::string(needle) },
        { "ciphers": [item] },
        sel_fixture_keys(),
      ),
    ) catch {
      _ => None
    }
    assert_eq(result is Some(_), expected)
  }
}
