///|
fn valid_item_read(req : Json, list : Bool) -> Bool {
  guard req is Object(fields) else { return false }
  for key, value in fields {
    let valid = match key {
      "name" | "user" | "folder" | "category" => value is String(_)
      "ignorecase" => value is True || value is False
      "field" =>
        !list &&
        value is String("username" | "public-key" | "otp" | "password" | "note")
      "reveal" => !list && (value is True || value is False)
      _ => false
    }
    if !valid {
      return false
    }
  }
  list || (fields.get("name") is Some(String(name)) && !name.is_empty())
}

///|
fn control_item_read(
  rt : AgentRuntime,
  payload : String,
  list~ : Bool,
) -> String {
  guard rt.active is Some(session) else { return "ERROR vault locked" }
  guard !session.ssh_only else {
    return "ERROR SSH-only session; full vault unlock required"
  }
  let raw = session.snapshot.raw
  guard raw is Object(_) else { return "ERROR vault snapshot unavailable" }
  let keys = session.vault_keys
  let req = @json.parse(payload, reject_duplicate_keys=true) catch {
    _ => return "ERROR invalid item request"
  }
  guard valid_item_read(req, list) else { return "ERROR invalid item request" }
  if list {
    if rt.policy.check("-", ListIdentities) is RequireApproval(_) {
      let _ = rt.audit.record("-", "list", "pending", "denied")
      return "ERROR denied by policy"
    }
    let rows = item_list_metadata(req, raw, keys) catch {
      _ => {
        let _ = rt.audit.record("-", "list", "auto", "error")
        return "ERROR could not list items"
      }
    }
    let _ = rt.audit.record("-", "list", "auto", "ok")
    return "ok\n" + rows.stringify()
  }
  let field = write_text(req, "field")
  if field is Some("password" | "note") && !(req is { "reveal": True, .. }) {
    return "ERROR field requires --reveal"
  }
  let item = write_find_cipher(req, raw, keys) catch {
    _ => return "ERROR could not select a unique item; use item list"
  }
  let id = sel_required(item, "id") catch { _ => return "ERROR invalid item" }
  // Authorize the resolved identity, not an alias or a user-supplied URI.
  let (op, action) : (@policy.Operation, String) = if field == Some("otp") {
    (Totp, "totp")
  } else {
    (ReadSecret, "read")
  }
  if rt.policy.check("item:" + id, op) is RequireApproval(_) {
    let _ = rt.audit.record(id, action, "pending", "denied")
    return "ERROR denied by policy"
  }
  let result = try {
    match field {
      None => item_metadata(item, raw, keys).stringify()
      Some(f) => item_read_field(item, keys, f)
    }
  } catch {
    _ => {
      let _ = rt.audit.record(id, action, "auto", "error")
      return "ERROR field unavailable"
    }
  }
  let _ = rt.audit.record(id, action, "auto", "ok")
  "ok\n" + result
}

///|
fn item_read_field(
  item : Json,
  keys : @vault.VaultKeys,
  field : String,
) -> String raise {
  let kind = sel_field(item, "type")
  let (obj, key) = match (field, kind) {
    ("note", Number(1, ..) | Number(2, ..)) if sel_field(item, "notes") is Null =>
      return ""
    ("note", _) => (item, "notes")
    ("username" | "password", Number(1, ..)) =>
      (sel_field(item, "login"), field)
    ("otp", Number(1, ..)) => (sel_field(item, "login"), "totp")
    ("public-key", Number(5, ..)) => (sel_field(item, "sshKey"), "publicKey")
    _ => fail("field unavailable")
  }
  let value = sel_plain(sel_required(obj, key), sel_key(item, keys))
  if field == "otp" {
    let params = parse_totp_field(value)
    totp_with_period(
      params.secret,
      @env.now() / 1000UL,
      params.period,
      digits=params.digits,
    )
  } else {
    value
  }
}
