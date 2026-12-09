///|
async fn write_json(
  verb : @http.RequestMethod,
  url : String,
  token : String,
  body : Json,
) -> Json raise HttpError {
  request_json(
    verb,
    url,
    { "Authorization": "Bearer \{token}", "Content-Type": "application/json" },
    body=body.stringify(),
  )
}

///|
pub async fn create_folder(
  endpoints : Endpoints,
  token : String,
  body : Json,
) -> Json raise HttpError {
  write_json(Post, endpoints.api + "/folders", token, body)
}

///|
pub async fn create_cipher(
  endpoints : Endpoints,
  token : String,
  body : Json,
) -> Json raise HttpError {
  write_json(Post, endpoints.api + "/ciphers", token, body)
}

///|
/// Keep the ID a single unambiguous path segment, even after URL normalization.
fn cipher_url(endpoints : Endpoints, id : String) -> String raise HttpError {
  guard !id.is_empty() && id != "." && id != ".." && url_encode(id) == id else {
    raise RequestFailed("invalid cipher ID")
  }
  endpoints.api + "/ciphers/" + id
}

///|
/// The encrypted body includes the caller's lastKnownRevisionDate, not a new timestamp.
pub async fn update_cipher(
  endpoints : Endpoints,
  token : String,
  id : String,
  body : Json,
) -> Json raise HttpError {
  write_json(Put, cipher_url(endpoints, id), token, body)
}

///|
/// Only PUT is soft delete: Vaultwarden's POST on the same path is a hard delete.
pub async fn trash_cipher(
  endpoints : Endpoints,
  token : String,
  id : String,
) -> Unit raise HttpError {
  ignore(
    request(
      Put,
      cipher_url(endpoints, id) + "/delete",
      { "Authorization": "Bearer \{token}" },
      empty_response=true,
    ),
  )
}
