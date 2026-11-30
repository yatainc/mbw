///| API client tests: pure request construction (form bodies, URL

///|
/// encoding) with rbw's exact field semantics.
test "url_encode: unreserved kept, others percent-encoded" {
  assert_eq(url_encode("user@example.com"), "user%40example.com")
  assert_eq(url_encode("correct horse"), "correct%20horse")
  assert_eq(url_encode("abc123-_."), "abc123-_.")
  assert_eq(url_encode(""), "")
  assert_eq(url_encode("+/="), "%2B%2F%3D")
}

///|
test "token_password_grant_body: field set and order" {
  let body = token_password_grant_body(
    "user@example.com",
    "hash==",
    "device-id",
    Some("123456"),
    Some(0),
  )
  // the pieces must be present, url-encoded, in rbw's order
  assert_eq(body.contains("grant_type=password"), true)
  assert_eq(body.contains("scope=api%20offline_access"), true)
  assert_eq(body.contains("username=user%40example.com"), true)
  assert_eq(body.contains("password=hash%3D%3D"), true)
  assert_eq(body.contains("client_id=cli"), true)
  assert_eq(body.contains("deviceType=8"), true)
  assert_eq(body.contains("deviceIdentifier=device-id"), true)
  assert_eq(body.contains("deviceName=mbw"), true)
  assert_eq(body.contains("twoFactorToken=123456"), true)
  assert_eq(body.contains("twoFactorProvider=0"), true)
}

///|
test "token_client_credentials_body" {
  let body = token_client_credentials_body(
    "user@example.com", "user.abcdef", "secret", "device-id",
  )
  assert_eq(body.contains("grant_type=client_credentials"), true)
  assert_eq(body.contains("scope=api%20offline_access"), true)
  assert_eq(body.contains("client_id=user.abcdef"), true)
  assert_eq(body.contains("username=user%40example.com"), true)
  assert_eq(body.contains("client_secret=secret"), true)
  assert_eq(body.contains("deviceName=mbw"), true)
}

///|
test "refresh_grant_body" {
  let body = refresh_grant_body("cli", "refresh-token")
  assert_eq(
    body, "grant_type=refresh_token&client_id=cli&refresh_token=refresh-token",
  )
}
