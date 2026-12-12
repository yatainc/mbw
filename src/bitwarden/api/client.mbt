///|
/// Vaultwarden only includes SSH items on sync for clients >= 2024.12.0.
pub const CLIENT_VERSION : String = "2025.10.0"

///|
/// Bitwarden device type 8 (the CLI's own value in rbw).
pub const DEVICE_TYPE : Int32 = 8

///|
pub suberror HttpError {
  /// Transport-level failure.
  RequestFailed(String)
  /// Keep only the status; error bodies may contain credentials.
  Status(Int32)
  RefreshRejected
  TotpRequired
  UnsupportedTwoFactor
  /// Response body or shape problems.
  BadResponse(String)
}

///|
/// Endpoints for a server (base + identity, rbw's semantics).
pub(all) struct Endpoints {
  /// e.g. "http://127.0.0.1:8000/api"
  api : String
  /// e.g. "http://127.0.0.1:8000/identity"
  identity : String
}

///|
fn device_fields(id : String) -> String {
  "&deviceType=\{DEVICE_TYPE}&deviceIdentifier=\{url_encode(id)}&deviceName=mbw&devicePushToken="
}

///|
/// Field order matches rbw's ConnectTokenReq serialization.
pub fn token_password_grant_body(
  email : String,
  ///| base64 of the master password hash (KDF auth hash)
  password_hash_b64 : String,
  device_id : String,
  totp? : String,
  remembered? : String,
) -> String {
  // An explicit code supersedes a previously issued device token.
  let factor = match (totp, remembered) {
    (Some(code), _) =>
      "\{url_encode(code)}&twoFactorProvider=0&twoFactorRemember=1"
    (None, Some(token)) => "\{url_encode(token)}&twoFactorProvider=5"
    (None, None) => "&twoFactorProvider="
  }
  "grant_type=password&scope=api%20offline_access&username=\{url_encode(email)}" +
  "&password=\{url_encode(password_hash_b64)}&client_id=cli" +
  device_fields(device_id) +
  "&twoFactorToken=\{factor}"
}

///|
/// Form body for the client_credentials (API key) grant.
pub fn token_client_credentials_body(
  email : String,
  client_id : String,
  client_secret : String,
  device_id : String,
) -> String {
  "grant_type=client_credentials&scope=api%20offline_access&client_id=\{url_encode(client_id)}" +
  "&username=\{url_encode(email)}&client_secret=\{url_encode(client_secret)}" +
  device_fields(device_id) +
  "&twoFactorToken=&twoFactorProvider="
}

///|
/// Form body for the refresh-token grant.
pub fn refresh_grant_body(client_id : String, refresh_token : String) -> String {
  "grant_type=refresh_token&client_id=\{url_encode(client_id)}&refresh_token=\{url_encode(refresh_token)}"
}

///|
/// Percent-encode for form bodies (RFC 3986 unreserved kept).
pub fn url_encode(s : String) -> String {
  let out = StringBuilder(capacity=s.length())
  let hex = b"0123456789ABCDEF"
  for byte in @utf8.encode(s) {
    let c = byte.to_char()
    if c.is_ascii_alphabetic() ||
      c.is_ascii_digit() ||
      c is ('-' | '.' | '_' | '~') {
      out.write_char(c)
    } else {
      out.write_char('%')
      out.write_char(hex[byte.to_int() >> 4].to_char())
      out.write_char(hex[byte.to_int() & 15].to_char())
    }
  }
  out.to_string()
}

///|
priv enum TokenGrant {
  Password
  Refresh
}

///|
// Vaultwarden 1.37.5 src/api/identity.rs: json_err_twofactor advertises
// provider IDs in a legacy array and as keys in the newer metadata map.
fn token_error(grant : TokenGrant, body : Bytes) -> HttpError {
  let j = @json.parse(
    @utf8.decode(body),
    max_nesting_depth=32,
    reject_duplicate_keys=true,
  ) catch {
    _ => return Status(400)
  }
  guard string_field(j, ["error"]) == Some("invalid_grant") else {
    return Status(400)
  }
  if grant is Refresh {
    return RefreshRejected
  }
  match field(j, ["TwoFactorProviders2", "twoFactorProviders2"]) {
    Some(Object(m)) if !m.is_empty() =>
      if m.contains("0") {
        TotpRequired
      } else {
        UnsupportedTwoFactor
      }
    Some(_) => Status(400)
    None =>
      match field(j, ["TwoFactorProviders", "twoFactorProviders"]) {
        Some(Array(ids)) if !ids.is_empty() =>
          if ids.any(fn(id) { id is String("0") || id is Number(0, ..) }) {
            TotpRequired
          } else {
            UnsupportedTwoFactor
          }
        _ => Status(400)
      }
  }
}

///|
async fn read_challenge(conn : @http.ClientConnection) -> Bytes {
  // Read one extra byte to distinguish an exact fit from a truncated body.
  let buf : FixedArray[Byte] = FixedArray::make(16385, 0)
  for offset = 0; offset < buf.length(); {
    let n = conn.read_into(buf.mut_view(start=offset)) catch { _ => return b"" }
    if n == 0 {
      return Bytes::from_array(buf[:offset])
    }
    continue offset + n
  }
  b""
}

///|
async fn request(
  verb : @http.RequestMethod,
  url : String,
  headers : @http.Headers,
  body? : String,
  empty_response~ : Bool = false,
  grant? : TokenGrant,
  timeout_ms~ : Int32 = 60_000,
) -> Bytes raise HttpError {
  guard url.split_once("://") is Some((scheme, rest)) &&
    rest.split_once("/") is Some((authority, path)) else {
    raise RequestFailed("invalid server URL")
  }
  let trust : @tls.TrustedRoot = if scheme == "https" &&
    @env.get_env_var("MBW_CA_FILE") is Some(ca) {
    @tls.CustomPemFile(ca)
  } else {
    @tls.SystemRoot
  }
  // Bound the whole exchange, including connect and body reads. Never replay a mutation.
  let result : Result[Bytes, HttpError] = @async.with_timeout(timeout_ms, () => {
    let conn = @http.ClientConnection(
      "\{scheme}://\{authority}",
      headers~,
      trust~,
    )
    defer conn.close()
    conn.request(verb, "/" + path.to_owned())
    if body is Some(text) {
      conn.text.write(text)
    }
    match conn.end_request().code {
      200 | 204 if empty_response => Ok(b"")
      200 => Ok(conn.read_all())
      400 if grant is Some(kind) => Err(token_error(kind, read_challenge(conn)))
      status => Err(Status(status))
    }
  }) catch {
    @async.TimeoutError => raise RequestFailed("request timed out")
    _ => raise RequestFailed("request failed")
  }
  match result {
    Ok(bytes) => bytes
    Err(error) => raise error
  }
}

///|
async fn request_json(
  verb : @http.RequestMethod,
  url : String,
  headers : @http.Headers,
  body? : String,
  grant? : TokenGrant,
) -> Json raise HttpError {
  let response = request(verb, url, headers, body?, grant?)
  @json.parse(@utf8.decode(response)) catch {
    _ => raise BadResponse("invalid JSON")
  }
}

///|
/// POST prelogin and parse the KDF parameters.
pub async fn prelogin(
  endpoints : Endpoints,
  email : String,
) -> PreloginRes raise HttpError {
  let body : Json = { "email": email }
  let j = request_json(
    Post,
    endpoints.identity + "/accounts/prelogin",
    { "Content-Type": "application/json", "Device-Type": "\{DEVICE_TYPE}" },
    body=body.stringify(),
  )
  parse_prelogin(j) catch {
    _ => raise HttpError::BadResponse("prelogin: parse failed")
  }
}

///|
/// POST the password grant; returns tokens and the protected key.
pub async fn login(
  endpoints : Endpoints,
  email : String,
  password_hash_b64 : String,
  device_id : String,
  totp? : String,
  remembered? : String,
) -> TokenRes raise HttpError {
  let body = token_password_grant_body(
    email,
    password_hash_b64,
    device_id,
    totp?,
    remembered?,
  )
  let j = request_json(
    Post,
    endpoints.identity + "/connect/token",
    { "Content-Type": "application/x-www-form-urlencoded" },
    body~,
    grant=Password,
  )
  parse_token(j) catch {
    _ => raise HttpError::BadResponse("token: parse failed")
  }
}

///|
/// Refresh responses need not rotate the refresh token or contain a profile key.
pub(all) struct RefreshRes {
  access_token : String
  refresh_token : String?
}

///|
pub async fn refresh_session(
  endpoints : Endpoints,
  refresh_token : String,
) -> RefreshRes raise HttpError {
  let j = request_json(
    Post,
    endpoints.identity + "/connect/token",
    { "Content-Type": "application/x-www-form-urlencoded" },
    body=refresh_grant_body("cli", refresh_token),
    grant=Refresh,
  )
  guard string_field(j, ["access_token"]) is Some(access_token) &&
    access_token != "" else {
    raise HttpError::BadResponse("refresh: invalid access token")
  }
  let rotation = match field(j, ["refresh_token"]) {
    None | Some(Null) => None
    Some(String(token)) if token != "" => Some(token)
    _ => raise HttpError::BadResponse("refresh: invalid refresh token")
  }
  { access_token, refresh_token: rotation, }
}

///| GET sync with the Bearer token and the client-version header that

///|
/// makes Vaultwarden include SSH key ciphers.
pub async fn sync_raw(
  endpoints : Endpoints,
  access_token : String,
) -> Json raise HttpError {
  request_json(Get, endpoints.api + "/sync", {
    "Authorization": "Bearer \{access_token}",
    "Bitwarden-Client-Version": CLIENT_VERSION,
  })
}

///|
pub async fn sync(
  endpoints : Endpoints,
  access_token : String,
) -> SyncData raise HttpError {
  let j = sync_raw(endpoints, access_token)
  parse_sync(j) catch {
    _ => raise HttpError::BadResponse("sync: parse failed")
  }
}
