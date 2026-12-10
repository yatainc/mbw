///|
test "create login maps flags to WRITE add and keeps URI order" {
  let (fields, yes, note) = write_args([
    "item", "create", "--category", "login", "--uri", "first", "--title", "-login",
    "--username", "user", "--folder", "F", "--uri", "second",
  ])
  assert_false(yes)
  assert_eq(note, Default)
  assert_eq(Json::object(fields), {
    "op": "add",
    "type": 1,
    "ignorecase": false,
    "name": "-login",
    "user": "user",
    "folder": "F",
    "uris": ["first", "second"],
  })
}

///|
test "create SSH key carries only metadata" {
  let (fields, _, note) = write_args([
    "item", "create", "--title", "key", "--category", "ssh-key",
  ])
  assert_eq(note, Default)
  assert_eq(Json::object(fields), {
    "op": "add",
    "type": 5,
    "ignorecase": false,
    "name": "key",
  })
}

///|
test "only selectors reach resolve; note and confirmation stay local" {
  let (fields, yes, _) = write_args([
    "item", "delete", "https://example.invalid/", "--username", "U", "--folder",
    "F", "-i", "--yes",
  ])
  assert_true(yes)
  assert_eq(Json::object(fields), {
    "op": "remove",
    "name": "https://example.invalid/",
    "ignorecase": true,
    "user": "U",
    "folder": "F",
  })
  for value in ["", "fixture\n"] {
    let (req, _, note) = write_args(["item", "edit", "n", "--note", value])
    assert_eq(note, Text(value))
    assert_eq(Json::object(req), {
      "op": "edit",
      "ignorecase": false,
      "name": "n",
    })
  }
  let (_, _, note) = write_args(["item", "edit", "n", "--note", "-", "-i"])
  assert_eq(note, Stdin)
}

///|
test "reject unsupported writes" {
  for
    args in [
      [],
      ["create", "item", "--category", "note", "--title", "n"],
      ["item", "edit", "n", "--stdin"],
      ["item", "edit", "n", "--note"],
      ["item", "edit", "n", "--note", "-i"],
      ["item", "edit", "n", "--note", "--folder"],
      ["item", "edit", "n", "--password", "fixture"],
      ["item", "delete", "n", "--note"],
      ["item", "create", "--title", "n"],
      ["item", "create", "--category", "other", "--title", "n"],
      [
        "item", "create", "--category", "note", "--title", "n", "--username", "u",
      ],
      ["item", "create", "--category", "ssh-key", "--title", "n", "--uri", "u"],
    ] {
    assert_true((Some(write_args(args)) catch { _ => None }) is None)
  }
}

///|
test "read envelope does not trim, reject or reinterpret the field value" {
  assert_eq(read_payload("ok\nERROR fixture\n\n"), Ok("ERROR fixture\n\n"))
  assert_eq(read_payload("ok\n"), Ok(""))
  assert_eq(read_payload("ERROR locked"), Err("ERROR locked"))
  assert_eq(read_payload("missing envelope"), Err("unexpected agent response"))
}

///|
test "item read requests" {
  assert_eq(
    Json::object(
      read_args([
        "item", "list", "--title", "Title", "--username", "U", "--folder", "F", "--category",
        "ssh-key", "-i",
      ]),
    ),
    {
      "name": "Title",
      "user": "U",
      "folder": "F",
      "category": "ssh-key",
      "ignorecase": true,
    },
  )
  assert_eq(Json::object(read_args(["item", "get", "n", "--otp"])), {
    "name": "n",
    "field": "otp",
  })
  for field in ["password", "note", "public-key", "username"] {
    assert_eq(
      Json::object(
        read_args(["item", "get", "n", "--fields", field, "--reveal"]),
      ),
      { "name": "n", "field": field, "reveal": true },
    )
  }
  for
    args in [
      ["item", "get"],
      ["item", "get", "n", "--fields", "note"],
      ["item", "get", "n", "--fields", "password"],
      ["item", "get", "n", "--fields", "username", "--otp"],
      ["item", "get", "n", "--fields", "private-key"],
      ["item", "list", "--fields", "password", "--reveal"],
    ] {
    assert_true((Some(read_args(args)) catch { _ => None }) is None)
  }
}
