///|
test "add keeps URI order and accepts option-like names after --" {
  let (fields, yes) = write_args([
    "add", "--uri", "first", "--folder", "F", "--uri", "second", "--", "-login",
    "user",
  ])
  assert_false(yes)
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
test "rm confirmation is local and does not change the selector" {
  let (fields, yes) = write_args([
    "rm", "https://example.invalid/", "-i", "--yes",
  ])
  assert_true(yes)
  assert_eq(Json::object(fields), {
    "op": "remove",
    "name": "https://example.invalid/",
    "ignorecase": true,
  })
}

///|
test "wrong operation flags and extra positionals fail without echoing arguments" {
  for
    args in [
      ["add"],
      ["edit", "n", "--yes"],
      ["add", "--note", "n", "u"],
      ["add", "--note", "n", "--uri", "U"],
      ["edit", "n", "u", "extra"],
      ["rm", "n", "--folder"],
      ["add", "n", "--password", "fixture"],
    ] {
    let invalid = try {
      ignore(write_args(args))
      false
    } catch {
      InvalidArgs => true
      _ => false
    }
    assert_true(invalid)
  }
}
