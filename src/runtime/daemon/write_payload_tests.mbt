///|
fn payload_fixture_key(n : Byte) -> @vault.KeySet {
  { enc_key: Bytes::make(32, n), mac_key: Bytes::make(32, n), }
}

///|
fn payload_fixture_keys() -> @vault.VaultKeys {
  {
    user_key: payload_fixture_key(1),
    org_keys: { "org": payload_fixture_key(2) },
    private_key: b"",
  }
}

///|
fn payload_plain(value : Json, key : @vault.KeySet) -> Bytes raise {
  guard value is String(s) else { fail("expected ciphertext") }
  @encstring.EncString::parse(s).decrypt_symmetric(key.enc_key, key.mac_key)
}

///|
test "write: type 5 encrypts a fresh matching OpenSSH identity for the owner" {
  let keys = payload_fixture_keys()
  let mut previous = ""
  for _ in 0..<2 {
    let body = write_cipher_body(
      { "op": "add", "type": 5, "name": "key" },
      None,
      "owner",
      Some("folder"),
      keys,
      "now",
    )
    guard body
      is {
        "type": Number(5, ..),
        "encryptedFor": String("owner"),
        "folderId": String("folder"),
        "sshKey": {
          "privateKey": private_pem,
          "publicKey": line,
          "keyFingerprint": fp,
          ..
        },
        ..
      } else {
      fail("wrong SSH item shape")
    }
    let key = keys.user_key
    let pem = @utf8.decode(payload_plain(private_pem, key))
    let public = @keys.parse_openssh_private(pem).public()
    assert_true(
      public.to_line("").trim_end() == @utf8.decode(payload_plain(line, key)),
    )
    assert_eq(public.fingerprint(), @utf8.decode(payload_plain(fp, key)))
    assert_true(public.fingerprint() != previous)
    previous = public.fingerprint()
  }
}

///|
test "write: personal login, note and folder use the account key" {
  let keys = payload_fixture_keys()
  let body = write_cipher_body(
    {
      "type": 1,
      "name": "entry",
      "user": "me",
      "uris": ["one", "two"],
      "password": "new",
    },
    None,
    "owner",
    Some("folder"),
    keys,
    "now",
  )
  guard body
    is {
      "type": Number(1, ..),
      "name": name,
      "login": {
        "username": user,
        "password": pw,
        "uris": [{ "uri": a, .. }, { "uri": b, .. }],
        ..
      },
      "folderId": String("folder"),
      "encryptedFor": String("owner"),
      ..
    } else {
    fail("wrong login shape")
  }
  for
    (v, expected) in [
      (name, b"entry"),
      (user, b"me"),
      (pw, b"new"),
      (a, b"one"),
      (b, b"two"),
    ] {
    assert_eq(payload_plain(v, keys.user_key), expected)
  }
  let note = write_cipher_body(
    { "type": 2, "name": "memo", "notes": "a\nb" },
    None,
    "owner",
    None,
    keys,
    "now",
  )
  guard note
    is { "secureNote": { "type": Number(0, ..), .. }, "notes": text, .. } else {
    fail("wrong secure note shape")
  }
  assert_eq(payload_plain(text, keys.user_key), b"a\nb")
  // bw CreateCommand.createFolder encrypts the name with the user key.
  guard write_folder_body("folder", keys) is { "name": folder, .. } else {
    fail("wrong folder shape")
  }
  assert_eq(payload_plain(folder, keys.user_key), b"folder")
}

///|
test "write: rbw edit prepends the previous ciphertext, preserves untouched fields and input" {
  let keys = payload_fixture_keys()
  let item = payload_fixture_key(3)
  // Independent openssl AES-256-CBC + HMAC-SHA256 vectors. Keys are 02/03
  // repeated, IV is 04 repeated. The decrypted values are the item key and "old".
  let wrapped = "2.BAQEBAQEBAQEBAQEBAQEBA==|+OKdI7oE8mtUuCXmQzBrFxFQJweo7A+5mOngyZVf9U4qdbNQXUSGb5IP9W1/ZMWhqDeu4hW0kRm8BfNndxEB9GsfVKQtOroaEpJT8+szOjc=|/0hsDoqPpJSIloJU/HG4dttbyFAdlndNbcx5tCwvVfQ="
  let old = "2.BAQEBAQEBAQEBAQEBAQEBA==|8sw1ynjfrgYHjnB5jmozTA==|DaAH3yD4AUjZZ8gtRqLnKiFEC87fWRP6RkcnHvu9w4w="
  let raw : Json = {
    "type": 1,
    "organizationId": "org",
    "key": wrapped,
    "revisionDate": "rev",
    "login": { "password": old, "totp": "untouched", "future": [1] },
    "fields": [{ "x": 1 }],
    "notes": "keep",
    "passwordHistory": [{ "prior": true }],
  }
  let before = raw.stringify()
  let edited = write_cipher_body(
    { "password": "new" },
    Some(raw),
    "owner",
    None,
    keys,
    "now",
  )
  guard edited
    is {
      "lastKnownRevisionDate": String("rev"),
      "encryptedFor": String("owner"),
      "login": {
        "password": pw,
        "totp": String("untouched"),
        "future": [Number(1, ..)],
        ..
      },
      "fields": [{ "x": Number(1, ..), .. }],
      "notes": String("keep"),
      "passwordHistory": [
        { "password": String(previous), "lastUsedDate": String("now"), .. },
        { "prior": True, .. },
      ],
      ..
    } else {
    fail("edit lost metadata")
  }
  assert_eq(payload_plain(pw, item), b"new")
  assert_eq(previous, old)
  let unchanged = write_cipher_body(
    { "password": "old", "notes": "" },
    Some(raw),
    "owner",
    None,
    keys,
    "now",
  )
  guard unchanged
    is {
      "login": { "password": String(same), .. },
      "notes": Null,
      "passwordHistory": [{ "prior": True, .. }],
      ..
    } else {
    fail("no-op password / clear note")
  }
  assert_eq(same, old)
  let cleared = write_cipher_body(
    { "password": "" },
    Some(raw),
    "owner",
    None,
    keys,
    "now",
  )
  guard cleared
    is {
      "login": { "password": Null, .. },
      "passwordHistory": [
        { "password": String(last), .. },
        { "prior": True, .. },
      ],
      ..
    } else {
    fail("clearing did not archive the previous password")
  }
  assert_eq(last, old)
  let notes_only = write_cipher_body(
    { "notes": "edited" },
    Some(raw),
    "owner",
    None,
    keys,
    "now",
  )
  guard notes_only
    is {
      "login": { "password": String(untouched), .. },
      "passwordHistory": [{ "prior": True, .. }],
      ..
    } else {
    fail("notes-only edit changed password history")
  }
  assert_eq(untouched, old)
  assert_eq(raw.stringify(), before)
}

///|
test "write: shared secure note without an item key uses its organization key" {
  let keys = payload_fixture_keys()
  let raw : Json = {
    "type": 2,
    "organizationId": "org",
    "key": Json::null(),
    "revisionDate": "rev",
    "secureNote": { "type": 0, "future": true },
    "folderId": "original",
    "name": "encrypted name",
  }
  let edited = write_cipher_body(
    { "name": "selector", "notes": "new" },
    Some(raw),
    "owner",
    None,
    keys,
    "now",
  )
  guard edited
    is {
      "notes": text,
      "name": String("encrypted name"),
      "folderId": String("original"),
      "secureNote": { "future": True, .. },
      ..
    } else {
    fail("note edit changed unrelated fields")
  }
  assert_eq(payload_plain(text, keys.org_keys["org"]), b"new")
  let missing_org : @vault.VaultKeys = { ..keys, org_keys: Map([]), }
  assert_true(
    try {
      let _ = write_cipher_body(
        { "notes": "new" },
        Some(raw),
        "owner",
        None,
        missing_org,
        "now",
      )
      false
    } catch {
      _ => true
    },
  )
}
