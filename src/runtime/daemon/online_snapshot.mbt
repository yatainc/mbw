///|
// A 401 on an access token is not evidence the refresh token is revoked. Retry only
// the idempotent snapshot GET and only once; never route a vault mutation through here.
async fn online_snapshot(
  rt : AgentRuntime,
  op : String,
) -> Result[(String, Json), String] {
  let cached = rt.access_token is Some(_)
  let revision = rt.revision
  for n in 0..<2 {
    let token = match online_access(rt, op) {
      Ok(t) => t
      Err(e) => return Err(e)
    }
    let raw = @api.sync_raw(endpoints_of(rt.config), token) catch {
      @api.HttpError::Status(401) => {
        guard revision == rt.revision else {
          return Err("ERROR " + op + ": session changed")
        }
        rt.access_token = None
        if n == 0 && cached && rt.refresh_token is Some(_) {
          continue
        }
        return Err("ERROR " + op + ": run mbw login again")
      }
      _ => return Err("ERROR " + op + ": could not read current vault")
    }
    return Ok((token, raw))
  }
  Err("ERROR " + op + ": could not read current vault")
}
