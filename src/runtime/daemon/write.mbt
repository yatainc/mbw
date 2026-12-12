///|
fn write_text(j : Json, key : String) -> String? {
  if j is Object(fields) && fields.get(key) is Some(String(value)) {
    Some(value)
  } else {
    None
  }
}

///|
fn valid_write(j : Json, resolve : Bool) -> Bool {
  guard j is Object(fields) &&
    j is { "op": String(op), "name": String(name), .. } &&
    !name.is_empty() else {
    return false
  }
  // SSH keys are generated here, never imported. Allow metadata only, even
  // when a disallowed field is empty or null.
  if op == "add" && j is { "type": Number(5, ..), .. } {
    return !resolve &&
      fields
      .iter()
      .all(pair => {
        match pair {
          ("op" | "name" | "type", _) => true
          ("folder", String(_)) | ("ignorecase", False) => true
          _ => false
        }
      })
  }
  for k, v in fields {
    match (k, v) {
      ("op" | "name" | "folder" | "user", String(_))
      | ("ignorecase", True | False)
      | ("type", Number(_, ..)) => ()
      ("uris", Array(xs)) if op == "add" && xs.iter().all(x => x is String(_)) =>
        ()
      ("password" | "notes", String(_)) if !resolve && op != "remove" => ()
      ("revisionDate" | "id", String(s)) if !resolve &&
        op != "add" &&
        !s.is_empty() => ()
      _ => return false
    }
  }
  match op {
    "add" if !resolve =>
      match fields.get("type") {
        Some(Number(1, ..)) => true
        Some(Number(2, ..)) =>
          !fields.contains("password") &&
          !fields.contains("user") &&
          fields.get("uris") is (None | Some(Array([])))
        _ => false
      }
    "edit" | "remove" =>
      resolve || (fields.contains("revisionDate") && fields.contains("id"))
    _ => false
  }
}

///|
async fn control_write(
  rt : AgentRuntime,
  payload : String,
  resolve~ : Bool,
) -> String {
  guard rt.active is Some(session) else { return "ERROR write: vault locked" }
  guard !session.ssh_only else {
    return "ERROR write: full vault unlock required"
  }
  guard rt.access_token is Some(token) else {
    return "ERROR write: run mbw login first"
  }
  guard !rt.writing && !rt.unlocking else {
    return "ERROR write: vault operation in progress"
  }
  let req = @json.parse(payload, reject_duplicate_keys=true) catch {
    _ => return "ERROR write: invalid request"
  }
  guard valid_write(req, resolve) && write_text(req, "op") is Some(op) else {
    return "ERROR write: invalid request"
  }
  rt.writing = true
  defer {
    rt.writing = false
  }
  // Invalidate any older sync response before preparing a mutation.
  if !resolve {
    rt.revision += 1UL
  }
  let revision = rt.revision
  let current = () => {
    rt.check_timeout()
    rt.running &&
    !rt.unlocking &&
    rt.revision == revision &&
    rt.access_token == Some(token)
  }
  let ep = endpoints_of(rt.config)
  let raw = @api.sync_raw(ep, token) catch {
    @api.HttpError::Status(401) => {
      if rt.access_token == Some(token) {
        rt.access_token = None
      }
      return "ERROR write: run mbw login again"
    }
    _ => return "ERROR write: could not read current vault"
  }
  guard current() else { return "ERROR write: session changed" }
  guard raw is { "profile": profile, .. } &&
    write_text(profile, "id") is Some(owner) &&
    !owner.is_empty() else {
    return "ERROR write: invalid server profile"
  }
  let sync = @api.parse_sync(raw) catch {
    _ => return "ERROR write: invalid server snapshot"
  }
  if !same_protected_key(session.snapshot.profile.key, sync.profile.key) {
    rt.unlocking = true
    defer {
      rt.unlocking = false
    }
    rt.lock()
    if rt.touchid_cache is Some(_) && !rt.erase_touchid() {
      return "ERROR write: protected key changed; could not remove enrollment"
    }
    return "ERROR write: protected key changed; password unlock required"
  }
  let keys = @vault.unlock_with_user_key(
    session.vault_keys.user_key,
    sync.profile.private_key,
    sync.profile.organizations,
  ) catch {
    _ => return "ERROR write: invalid vault keys"
  }
  let (existing, target, metadata) : (Json?, String, Json) = if op == "add" {
    (None, "new", Json::null())
  } else {
    let cipher = write_find_cipher(req, raw, keys) catch {
      _ => return "ERROR write: could not select a unique item; use its UUID"
    }
    if cipher is { "edit": False, .. } {
      return "ERROR write: item is read-only"
    }
    guard cipher
      is { "id": String(id), "revisionDate": String(stamp), "type": kind, .. } &&
      !id.is_empty() &&
      !stamp.is_empty() else {
      return "ERROR write: invalid server item"
    }
    if op == "edit" && !(kind is Number(1, ..) || kind is Number(2, ..)) {
      return "ERROR write: only login and secure note items can be edited"
    }
    if !resolve &&
      !(req is { "id": String(i), "revisionDate": String(s), "type": k, .. } &&
      i == id &&
      s == stamp &&
      k == kind) {
      return "ERROR write: selected item changed; start again"
    }
    (Some(cipher), id, { "id": id, "revisionDate": stamp, "type": kind })
  }
  if rt.policy.check("item:" + target, WriteItem) is RequireApproval(_) {
    let _ = rt.audit.record("-", op, "pending", "denied")
    return "ERROR write: denied by policy"
  }
  if resolve {
    return metadata.stringify()
  }
  if op == "edit" &&
    write_text(req, "password") is None &&
    write_text(req, "notes") is None {
    return "ok"
  }
  if op == "remove" && existing is Some({ "type": Number(5, ..), .. }) {
    // On a lost HTTP response or a process restart the deleted key must not remain signable.
    if !retire_signing_item(rt, session, target) {
      return "ERROR write: could not retire local signing key; no deletion sent"
    }
  }
  let online : WriteSnapshot = { ep, token, raw, keys, owner, }
  let result = online.submit(op, target, req, existing, current) catch {
    @api.HttpError::Status(401) => {
      if rt.access_token == Some(token) {
        rt.access_token = None
      }
      Err("ERROR write: unauthorized; sync before retrying")
    }
    @api.HttpError::Status(status) =>
      Err("ERROR write: server returned HTTP \{status}; sync before retrying")
    _ => Err("ERROR write: result uncertain; sync before retrying")
  }
  let outcome = if result is Ok(_) { "ok" } else { "error" }
  ignore(rt.audit.record("-", op, "auto", outcome))
  let receipt = match result {
    Ok(receipt) => receipt
    Err(reason) => return reason
  }
  // Acknowledged remote writes are never replayed to repair a local snapshot.
  let synced = current() && !control_sync(rt).has_prefix("ERROR")
  if receipt is Some(fields) {
    if !synced {
      fields["syncPending"] = Json::boolean(true)
    }
    return Json::object(fields).stringify()
  }
  if synced {
    "ok"
  } else {
    "ERROR write: server accepted change; local vault needs sync (do not resend)"
  }
}

///|
priv struct WriteSnapshot {
  ep : @api.Endpoints
  token : String
  raw : Json
  keys : @vault.VaultKeys
  owner : String
}

///|
async fn WriteSnapshot::submit(
  self : WriteSnapshot,
  op : String,
  target : String,
  req : Json,
  existing : Json?,
  current : () -> Bool,
) -> Result[Map[String, Json]?, String] raise @api.HttpError {
  let { ep, token, keys, raw, owner, } = self
  let mut attempted = false
  try {
    let mut folder_id = None
    if op == "add" && write_text(req, "folder") is Some(name) {
      folder_id = write_find_folder(name, raw, keys)
      if folder_id is None {
        let folder = write_folder_body(name, keys)
        attempted = true
        let created = @api.create_folder(ep, token, folder)
        guard write_text(created, "id") is Some(id) && !id.is_empty() else {
          fail("invalid folder")
        }
        folder_id = Some(id)
      }
    }
    guard current() else { fail("session changed") }
    if op == "remove" {
      attempted = true
      @api.trash_cipher(ep, token, target)
      return Ok(None)
    }
    let stamp = @date.Moment::of_epoch(now_ms() / 1000L).to_iso_string()
    let mut generated = None
    let body = write_cipher_body(req, existing, owner, folder_id, keys, stamp, on_public=pubkey => {
      generated = Some(pubkey)
    })
    attempted = true
    if op == "edit" {
      ignore(@api.update_cipher(ep, token, target, body))
      return Ok(None)
    }
    let created = @api.create_cipher(ep, token, body)
    guard write_text(created, "id") is Some(id) &&
      id.length() == 36 &&
      sel_uuid(id) is Some(_) else {
      fail("invalid create response")
    }
    let receipt : Map[String, Json] = { "id": id }
    if generated is Some(key) {
      receipt["publicKey"] = Json::string(key.to_line("").trim_end().to_owned())
      receipt["fingerprint"] = Json::string(key.fingerprint())
    }
    Ok(Some(receipt))
  } catch {
    @api.HttpError::Status(_) as e => raise e
    _ if attempted => Err("ERROR write: result uncertain; sync before retrying")
    _ => Err("ERROR write: cannot prepare mutation")
  }
}
