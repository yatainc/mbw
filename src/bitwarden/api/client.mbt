///| The Bitwarden HTTP API client (P1.9). Mirrors rbw `src/api.rs`:

///| - prelogin: `POST <identity>/accounts/prelogin` (JSON)

///| - login (password grant): `POST <identity>/connect/token`

///|   (form-encoded; rbw's DEVICE_TYPE = 8)

///| - login (client_credentials / API key): same endpoint — used by

///|   `register`

///| - sync: `GET <api>/sync` with a Bearer token and the client-version

///|   header that makes Vaultwarden include SSH keys (rbw pins 2024.12.0)

///|

///| The client is transport-light: request construction and response

///| parsing are pure and testable; the HTTP calls go through

///| core/async/http. Tests exercise the pure parts with fixtures; live

///| calls are exercised in P2L.

///| Client version advertised on sync — rbw uses "2024.12.0"; a newer

///|
/// value also passes Vaultwarden's gate (>= 2024.12.0).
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

///| Build the identity/connect/token form body for the password grant.

///|
/// Field order matches rbw's ConnectTokenReq serialization.
pub fn token_password_grant_body(
  email : String,
  ///| base64 of the master password hash (KDF auth hash)
  password_hash_b64 : String,
  device_id : String,
  two_factor_token : String?,
  two_factor_provider : Int32?,
) -> String {
  let mut s : String = "grant_type=password&scope=api%20offline_access&username="
  s = s + url_encode(email)
  s = s + "&password=" + url_encode(password_hash_b64)
  s = s + "&client_id=cli&deviceType=\{DEVICE_TYPE}"
  s = s + "&deviceIdentifier=" + url_encode(device_id)
  s = s + "&deviceName=mbw"
  s = s + "&devicePushToken="
  match two_factor_token {
    Some(t) => s = s + "&twoFactorToken=" + url_encode(t)
    None => s = s + "&twoFactorToken="
  }
  match two_factor_provider {
    Some(p) => s = s + "&twoFactorProvider=\{p}"
    None => s = s + "&twoFactorProvider="
  }
  s
}

///|
/// Form body for the client_credentials (API key) grant.
pub fn token_client_credentials_body(
  email : String,
  client_id : String,
  client_secret : String,
  device_id : String,
) -> String {
  let mut s : String = "grant_type=client_credentials&scope=api%20offline_access"
  s = s + "&client_id=" + url_encode(client_id)
  s = s + "&username=" + url_encode(email)
  s = s + "&client_secret=" + url_encode(client_secret)
  s = s + "&deviceType=\{DEVICE_TYPE}"
  s = s + "&deviceIdentifier=" + url_encode(device_id)
  s = s + "&deviceName=mbw"
  s = s + "&devicePushToken="
  s = s + "&twoFactorToken=&twoFactorProvider="
  s
}

///|
/// Form body for the refresh-token grant.
pub fn refresh_grant_body(client_id : String, refresh_token : String) -> String {
  "grant_type=refresh_token&client_id=" +
  url_encode(client_id) +
  "&refresh_token=" +
  url_encode(refresh_token)
}

///|
/// Percent-encode for form bodies (RFC 3986 unreserved kept).
pub fn url_encode(s : String) -> String {
  // E-2 fix: Array+join instead of byte-by-byte String concat (O(n) vs O(n²))
  let b = @utf8.encode(s)
  let parts : Array[String] = []
  for i = 0; i < b.length(); i = i + 1 {
    let c = b[i]
    if (c >= b'a' && c <= b'z') ||
      (c >= b'A' && c <= b'Z') ||
      (c >= b'0' && c <= b'9') ||
      c == b'-' ||
      c == b'.' ||
      c == b'_' ||
      c == b'~' {
      parts.push(@utf8.decode(b[i:i + 1]) catch { _ => "" })
    } else {
      parts.push("%" + hex_byte(c))
    }
  }
  parts.join("")
}

///|
fn hex_byte(c : Byte) -> String {
  let hex = "0123456789ABCDEF"
  let hi = (c.to_int() >> 4) & 0xF
  let lo = c.to_int() & 0xF
  let b = @utf8.encode(hex)
  let h : String = @utf8.decode(b[hi:hi + 1]) catch { _ => "0" }
  let l : String = @utf8.decode(b[lo:lo + 1]) catch { _ => "0" }
  h + l
}

///|
async fn request(
  verb : @http.RequestMethod,
  url : String,
  headers : @http.Headers,
  body? : String,
  empty_response~ : Bool = false,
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
  let conn = @http.ClientConnection(
    "\{scheme}://\{authority}",
    headers~,
    trust~,
  ) catch {
    _ => raise RequestFailed("connection failed")
  }
  defer conn.close()
  let (status, response) = try {
    conn.request(verb, "/" + path.to_owned())
    if body is Some(text) {
      conn.text.write(text)
    }
    let response = conn.end_request()
    (
      response.code,
      if response.code == 200 && !empty_response {
        conn.read_all()
      } else {
        b""
      },
    )
  } catch {
    _ => raise RequestFailed("request failed")
  }
  if status != 200 && !(empty_response && status == 204) {
    raise Status(status)
  }
  response
}

///|
async fn request_json(
  verb : @http.RequestMethod,
  url : String,
  headers : @http.Headers,
  body? : String,
) -> Json raise HttpError {
  let response = request(verb, url, headers, body?)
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
  let body : String = "{\"email\":" + json_string(email) + "}"
  let j = request_json(
    Post,
    endpoints.identity + "/accounts/prelogin",
    { "Content-Type": "application/json", "Device-Type": "\{DEVICE_TYPE}" },
    body~,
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
  two_factor_token : String?,
  two_factor_provider : Int32?,
) -> TokenRes raise HttpError {
  let body = token_password_grant_body(
    email, password_hash_b64, device_id, two_factor_token, two_factor_provider,
  )
  let j = request_json(
    Post,
    endpoints.identity + "/connect/token",
    { "Content-Type": "application/x-www-form-urlencoded" },
    body~,
  )
  parse_token(j) catch {
    _ => raise HttpError::BadResponse("token: parse failed")
  }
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

///|
fn json_string(s : String) -> String {
  @json.to_json(s).stringify()
}
