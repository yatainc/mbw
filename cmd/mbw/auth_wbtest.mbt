///|
test "authenticator resubmit preserves password and leading zeroes" {
  let password = "fixture\"\\ \n"
  for verb in ["LOGIN", "UNLOCK", "TOUCHID_SETUP"] {
    let command = totp_command(verb, password, "012345").unwrap()
    let (name, json) = command.split_once(" ").unwrap()
    assert_eq(name.to_owned(), verb + "_TOTP")
    assert_eq(@json.parse(json.to_owned()), {
      "password": Json::string(password),
      "code": "012345",
    })
  }
}

///|
test "authenticator code is exactly six ASCII digits" {
  for
    code in [
      "", "12345", "1234567", "12345a", " 12345", "12345\n", "１２３４５６",
      "١٢٣٤٥٦",
    ] {
    assert_true(totp_command("LOGIN", "fixture", code) is None)
  }
}
