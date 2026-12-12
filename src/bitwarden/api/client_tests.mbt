///| API client tests: pure request construction (form bodies, URL

///|
/// encoding) with rbw's exact field semantics.
test "url_encode: unreserved kept, others percent-encoded" {
  assert_eq(url_encode("user@example.com"), "user%40example.com")
  assert_eq(url_encode("correct horse"), "correct%20horse")
  assert_eq(url_encode("abc123-_."), "abc123-_.")
  assert_eq(url_encode(""), "")
  assert_eq(url_encode("+/="), "%2B%2F%3D")
  assert_eq(url_encode("~日\n%&"), "~%E6%97%A5%0A%25%26")
}

///|
test "token_password_grant_body: field set and order" {
  let body = token_password_grant_body(
    "user@example.com",
    "hash==",
    "device-id",
    totp="123456",
  )
  assert_eq(
    body,
    "grant_type=password&scope=api%20offline_access&username=user%40example.com" +
    "&password=hash%3D%3D&client_id=cli&deviceType=8&deviceIdentifier=device-id" +
    "&deviceName=mbw&devicePushToken=&twoFactorToken=123456&twoFactorProvider=0&twoFactorRemember=1",
  )
}

///|
test "token_client_credentials_body" {
  let body = token_client_credentials_body(
    "user@example.com", "user.abcdef", "secret", "device-id",
  )
  assert_eq(
    body,
    "grant_type=client_credentials&scope=api%20offline_access&client_id=user.abcdef" +
    "&username=user%40example.com&client_secret=secret&deviceType=8&deviceIdentifier=device-id" +
    "&deviceName=mbw&devicePushToken=&twoFactorToken=&twoFactorProvider=",
  )
}

///|
test "refresh_grant_body" {
  let body = refresh_grant_body("cli", "refresh-token")
  assert_eq(
    body, "grant_type=refresh_token&client_id=cli&refresh_token=refresh-token",
  )
}
