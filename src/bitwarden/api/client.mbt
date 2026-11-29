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
///| value also passes Vaultwarden's gate (>= 2024.12.0).
pub const CLIENT_VERSION : String = "2025.10.0"

///| Bitwarden device type 8 (the CLI's own value in rbw).
pub const DEVICE_TYPE : Int = 8

pub suberror HttpError {
  ///| Transport-level failure.
  RequestFailed(String)
  ///| Non-200 response: (status, body).
  Status(Int, String)
  ///| Response body or shape problems.
  BadResponse(String)
}

///| Endpoints for a server (base + identity, rbw's semantics).
pub(all) struct Endpoints {
  ///| e.g. "http://127.0.0.1:8000/api"
  api : String
  ///| e.g. "http://127.0.0.1:8000/identity"
  identity : String
}

///| Build the identity/connect/token form body for the password grant.
///| Field order matches rbw's ConnectTokenReq serialization.
pub fn token_password_grant_body(
  email : String,
  ///| base64 of the master password hash (KDF auth hash)
  password_hash_b64 : String,
  device_id : String,
  two_factor_token : String?,
  two_factor_provider : Int?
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

///| Form body for the client_credentials (API key) grant.
pub fn token_client_credentials_body(
  email : String,
  client_id : String,
  client_secret : String,
  device_id : String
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

///| Form body for the refresh-token grant.
pub fn refresh_grant_body(
  client_id : String,
  refresh_token : String
) -> String {
  "grant_type=refresh_token&client_id=" + url_encode(client_id) +
  "&refresh_token=" + url_encode(refresh_token)
}

///| Percent-encode for form bodies (RFC 3986 unreserved kept).
pub fn url_encode(s : String) -> String {
  let b = @utf8.encode(s)
  let mut out : String = ""
  for i = 0; i < b.length(); i = i + 1 {
    let c = b[i]
    let keep = (c >= b'A' && c <= b'Z') ||
      (c >= b'a' && c <= b'z') ||
      (c >= b'0' && c <= b'9') ||
      c == b'-' || c == b'_' || c == b'.' || c == b'~'
    if keep {
      out = out + char_of(c)
    } else {
      out = out + "%" + hex2(c)
    }
  }
  out
}

fn char_of(c : Byte) -> String {
  try @utf8.decode(Bytes::from_array([c])) catch { _ => "" }
}

fn hex2(c : Byte) -> String {
  let hi = (c.to_uint() >> 4) & 0xFU
  let lo = c.to_uint() & 0xFU
  hex_digit(hi) + hex_digit(lo)
}

fn hex_digit(v : UInt) -> String {
  if v < 10U {
    char_of((b'0' + v.to_byte()))
  } else {
    char_of((b'A' + (v - 10U).to_byte()))
  }
}

///| POST prelogin and parse the KDF parameters.
pub async fn prelogin(
  endpoints : Endpoints,
  email : String
) -> PreloginRes raise HttpError {
  let body : String = "{\"email\":" + json_string(email) + "}"
  let (header, resp) = try {
    @http.post_text(
      endpoints.identity + "/accounts/prelogin",
      body,
      headers = {
        "Content-Type": "application/json",
        "Device-Type": "\{DEVICE_TYPE}",
      },
    )
  } catch {
    e => raise HttpError::RequestFailed("prelogin: \{e}")
  }
  if header.code != 200 {
    let body_text = try resp.text() catch { _ => "" }
    raise HttpError::Status(header.code, body_text)
  }
  let j = try resp.json() catch { _ => raise HttpError::BadResponse("prelogin: bad JSON") }
  try parse_prelogin(j) catch {
    _ => raise HttpError::BadResponse("prelogin: parse failed")
  }
}

///| POST the password grant; returns tokens and the protected key.
pub async fn login(
  endpoints : Endpoints,
  email : String,
  password_hash_b64 : String,
  device_id : String,
  two_factor_token : String?,
  two_factor_provider : Int?
) -> TokenRes raise HttpError {
  let body = token_password_grant_body(
    email,
    password_hash_b64,
    device_id,
    two_factor_token,
    two_factor_provider,
  )
  let (header, resp) = try {
    @http.post_text(
      endpoints.identity + "/connect/token",
      body,
      headers = { "Content-Type": "application/x-www-form-urlencoded" },
    )
  } catch {
    e => raise HttpError::RequestFailed("login: \{e}")
  }
  if header.code != 200 {
    let body_text = try resp.text() catch { _ => "" }
    raise HttpError::Status(header.code, body_text)
  }
  let j = try resp.json() catch { _ => raise HttpError::BadResponse("token: bad JSON") }
  try parse_token(j) catch {
    _ => raise HttpError::BadResponse("token: parse failed")
  }
}

///| GET sync with the Bearer token and the client-version header that
///| makes Vaultwarden include SSH key ciphers.
pub async fn sync(
  endpoints : Endpoints,
  access_token : String
) -> SyncData raise HttpError {
  let (header, resp) = try {
    @http.get(
      endpoints.api + "/sync",
      headers = {
        "Authorization": "Bearer \{access_token}",
        "Bitwarden-Client-Version": CLIENT_VERSION,
      },
    )
  } catch {
    e => raise HttpError::RequestFailed("sync: \{e}")
  }
  if header.code != 200 {
    let body_text = try resp.text() catch { _ => "" }
    raise HttpError::Status(header.code, body_text)
  }
  let j = try resp.json() catch { _ => raise HttpError::BadResponse("sync: bad JSON") }
  try parse_sync(j) catch {
    _ => raise HttpError::BadResponse("sync: parse failed")
  }
}

fn json_string(s : String) -> String {
  (@json.to_json(s)).stringify()
}
