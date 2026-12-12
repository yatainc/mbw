///|
pub async fn handle_agent_control(
  rt : AgentRuntime,
  command : String,
) -> String {
  // A peer may already have been waiting for a frame when another peer sent STOP.
  guard rt.running else { return "ERROR agent stopping" }
  rt.check_timeout()
  let (cmd, rest) = match command.split_once(" ") {
    Some((verb, argument)) => (verb.to_owned(), argument.to_owned())
    None => (command, "")
  }

  match cmd {
    "PING" => "pong"
    "STATUS" => control_status(rt)
    "LOCK" => {
      rt.lock()
      "ok"
    }
    "TOUCHID_AVAILABLE" =>
      if rt.enrollment_error is Some(reason) {
        "ERROR " + reason
      } else if rt.touchid_cache is Some(_) {
        "yes"
      } else {
        "no"
      }
    "ITEM_LIST" | "ITEM_GET" =>
      control_item_read(rt, rest, list=cmd == "ITEM_LIST")
    "STOP" => {
      rt.lock_and_forget_login()
      rt.running = false
      "ok"
    }
    "LOGIN"
    | "UNLOCK"
    | "TOUCHID_SETUP"
    | "LOGIN_TOTP"
    | "UNLOCK_TOTP"
    | "TOUCHID_SETUP_TOTP" => {
      let (password, code) = if cmd.has_suffix("_TOTP") {
        guard parse_auth_reply(rest) is Some((password, code)) else {
          return "ERROR authentication: invalid TOTP request"
        }
        (password, Some(code))
      } else {
        (rest, None)
      }
      if cmd is ("LOGIN" | "LOGIN_TOTP") {
        rt.exclusive("ERROR login: authentication already in progress", () => {
          control_login(rt, password, code)
        })
      } else {
        rt.exclusive("ERROR unlock: already in progress", () => {
          control_unlock(
            rt,
            password,
            code,
            enroll=cmd is ("TOUCHID_SETUP" | "TOUCHID_SETUP_TOTP"),
          )
        })
      }
    }
    "TOUCHID_UNLOCK" =>
      rt.exclusive("ERROR unlock: already in progress", () => {
        control_unlock_touchid(rt)
      })
    "TOUCHID_REMOVE" =>
      rt.exclusive("ERROR remove: vault operation in progress", () => {
        control_remove_touchid(rt)
      })
    "SYNC" =>
      rt.exclusive("ERROR sync: vault write in progress", () => control_sync(rt))
    "WRITE" | "WRITE_RESOLVE" =>
      rt.exclusive("ERROR write: vault operation in progress", () => {
        control_write(rt, rest, resolve=cmd == "WRITE_RESOLVE")
      })
    _ => "ERROR unknown command"
  }
}

///|
/// Only the outer command owns the operation. A write's follow-up sync runs
/// under the same guard. LOCK/STOP stay outside it and invalidate the revision.
async fn AgentRuntime::exclusive(
  self : AgentRuntime,
  busy_error : String,
  run : async () -> String,
) -> String {
  guard !self.busy else { return busy_error }
  self.busy = true
  defer {
    self.busy = false
  }
  run()
}

///|
fn control_status(rt : AgentRuntime) -> String {
  let vault = match rt.active {
    None => "locked"
    Some(session) =>
      "unlocked \{session.ssh_keys.length()} keys \{session.snapshot.cipher_entries.length()} items"
  }
  let auth = if rt.access_token is Some(_) {
    "logged in"
  } else if rt.refresh_token is Some(_) &&
    (rt.active is Some(_) || rt.touchid_cache is None) {
    "not logged in (refresh available)"
  } else {
    "not logged in"
  }
  let synced = match rt.last_sync {
    Some(time) => "\{time} (Unix ms)"
    None => "never"
  }
  let touchid = if rt.enrollment_error is Some(reason) {
    reason
  } else if rt.touchid_cache is Some(_) {
    "enrolled"
  } else {
    "not enrolled"
  }
  "\{vault}; server: \{auth}; last sync: \{synced}; touchid: \{touchid}"
}

///|
fn parse_auth_reply(payload : String) -> (String, String)? {
  let req = @json.parse(payload, reject_duplicate_keys=true) catch {
    _ => return None
  }
  guard req is Object(fields) &&
    fields.length() == 2 &&
    fields.get("password") is Some(String(password)) &&
    fields.get("code") is Some(String(code)) &&
    code.length() == 6 &&
    code.iter().all(c => c.is_ascii_digit()) else {
    return None
  }
  Some((password, code))
}

///|
priv enum AuthFailure {
  Challenge
  Rejected(String)
}

///|
fn AuthFailure::response(self : AuthFailure, operation : String) -> String {
  match self {
    Challenge => "TOTP_REQUIRED"
    Rejected(reason) => "ERROR \{operation}: \{reason}"
  }
}

///|
fn forget_remembered(rt : AgentRuntime) -> Bool {
  rt.remembered = None
  rt.remember_known = true
  rt.cache_kek is None || rt.persist_active()
}

///|
async fn authenticate(
  rt : AgentRuntime,
  password : String,
  code : String?,
) -> Result[(@kdf.AccountKeys, String), AuthFailure] {
  let cfg = rt.config
  if password.is_empty() {
    return Err(Rejected("no password"))
  }
  let endpoints = endpoints_of(cfg)

  let revision = rt.revision
  let prelogin = @api.prelogin(endpoints, cfg.email) catch {
    _ => return Err(Rejected("prelogin failed (check base_url and network)"))
  }

  guard revision == rt.revision else { return Err(Rejected("session changed")) }
  let kdf : @kdf.Kdf = if prelogin.kdf == 0 {
    @kdf.Pbkdf2Sha256(prelogin.kdf_iterations)
  } else {
    @kdf.Argon2id(
      prelogin.kdf_iterations,
      prelogin.kdf_memory.unwrap_or(64),
      prelogin.kdf_parallelism.unwrap_or(4),
    )
  }
  let keys = @kdf.derive_keys(cfg.email, password, kdf) catch {
    _ => return Err(Rejected("KDF failed"))
  }

  let auth_hash_b64 = @base64.encode(keys.auth_hash)
  let remembered = if code is None { rt.remembered } else { None }
  let token = @api.login(
    endpoints,
    cfg.email,
    auth_hash_b64,
    DEVICE_ID,
    totp?=code,
    remembered?,
  ) catch {
    _ if revision != rt.revision => return Err(Rejected("session changed"))
    @api.HttpError::TotpRequired
    | @api.HttpError::UnsupportedTwoFactor as challenge => {
      // A challenge without a device token says nothing about one still sealed on disk.
      if remembered is Some(_) && !forget_remembered(rt) {
        return Err(Rejected("could not update cached credentials"))
      }
      if challenge is @api.HttpError::UnsupportedTwoFactor {
        return Err(
          Rejected("server requires an unsupported two-step login method"),
        )
      }
      if code is Some(_) {
        return Err(Rejected("authenticator code rejected"))
      }
      return Err(Challenge)
    }
    @api.HttpError::Status(status) =>
      return Err(Rejected("login failed (HTTP \{status})"))
    _ => return Err(Rejected("login failed"))
  }
  guard revision == rt.revision else { return Err(Rejected("session changed")) }
  if token.two_factor_token is Some(value) && !value.is_empty() {
    rt.remembered = Some(value)
    rt.remember_known = true
  }
  rt.refresh_known = true
  rt.refresh_token = Some(token.refresh_token)
  Ok((keys, token.access_token))
}

///|
async fn control_login(
  rt : AgentRuntime,
  password : String,
  code : String?,
) -> String {
  match authenticate(rt, password, code) {
    Ok((_, token)) if rt.running => {
      if rt.cache_kek is Some(_) && !rt.persist_active() {
        return "ERROR login: could not save credentials"
      }
      rt.access_token = Some(token)
      "ok"
    }
    Ok(_) => "ERROR login: agent stopping"
    Err(reason) => reason.response("login")
  }
}

///|
async fn control_unlock(
  rt : AgentRuntime,
  password : String,
  code : String?,
  enroll~ : Bool,
) -> String {
  if enroll && rt.enrollment_error is Some(reason) {
    return "ERROR enroll: " + reason
  }
  let revision = rt.revision
  let (keys, token) = match authenticate(rt, password, code) {
    Ok(result) => result
    Err(reason) => return reason.response("unlock")
  }
  let sync = full_sync(@api.sync_raw(endpoints_of(rt.config), token)) catch {
    _ => return "ERROR unlock: sync failed"
  }

  guard revision == rt.revision else { return "ERROR unlock: session changed" }
  finish_unlock(rt, sync, keys, token, enroll~, wrap=(kek, scope) => {
    @biometry.se_wrap(kek, scope~)
  })
}

///|
async fn finish_unlock(
  rt : AgentRuntime,
  sync : @api.SyncData,
  keys : @kdf.AccountKeys,
  token : String,
  enroll~ : Bool,
  wrap~ : async (Bytes, String) -> String?,
) -> String {
  let revision = rt.revision
  if rt.touchid_cache is Some(cache) &&
    cache.marker !=
    protected_key_marker(cache.binding + protected_key_marker(sync.profile.key)) {
    rt.lock()
    if !rt.erase_touchid() {
      return "ERROR unlock: old Touch ID registration could not be fully removed"
    }
    return "ERROR unlock: protected key changed; password unlock required"
  }
  // LOCK cancels activation, not changes already observed before wrapping.
  // Only invalidate the original enrollment, never a successful replacement.
  let prior = rt.touchid_cache
  defer (if prior is Some(old) &&
    rt.touchid_cache is Some(current) &&
    physical_equal(old, current) {
    ignore(rt.discard_stale_cache(sync))
  })
  let stretched : @vault.KeySet = {
    enc_key: keys.enc_key,
    mac_key: keys.mac_key,
  }
  let vault_keys = @vault.unlock(
    stretched,
    sync.profile.key,
    sync.profile.private_key,
    sync.profile.organizations,
  ) catch {
    IncorrectPassword => return "ERROR unlock: incorrect password"
    Malformed(msg) => return "ERROR unlock: vault malformed: \{msg}"
  }

  let wrapped = if !enroll &&
    rt.touchid_cache is Some(cache) &&
    rt.cache_kek is Some(kek) {
    Some((kek, cache.wrapped_kek))
  } else if enroll || rt.touchid_cache is Some(_) {
    guard rt.touchid_scope() is Some(scope) else {
      return "ERROR enroll: no private storage"
    }
    let kek = @moonseed.bytes(64, @system.source) catch {
      _ => return "ERROR enroll: key generation failed"
    }
    guard wrap(kek, scope) is Some(value) else {
      return "ERROR enroll: Secure Enclave wrap failed"
    }
    Some((kek, value))
  } else {
    None
  }
  guard revision == rt.revision else { return "ERROR unlock: session changed" }
  let (session, response) = match prepare_session(sync, vault_keys) {
    Ok(result) => result
    Err(reason) => return reason
  }
  let synced_at = now_ms()
  if wrapped is Some((kek, blob)) {
    if !rt.save_cache(session, kek, blob, synced_at) {
      session.sealing_key.wipe()
      rt.lock()
      return "ERROR unlock: could not save Touch ID registration"
    }
    rt.cache_kek = Some(kek)
  }
  rt.access_token = Some(token)
  rt.last_sync = Some(synced_at)
  rt.activate(session)
  response
}

///|
async fn control_unlock_touchid(rt : AgentRuntime) -> String {
  if rt.enrollment_error is Some(reason) {
    return "ERROR Touch ID: " + reason
  }
  if rt.active is Some(_) {
    return "ERROR Touch ID: vault already unlocked"
  }
  guard rt.touchid_cache is Some(cache) else {
    return "ERROR Touch ID: not enrolled; use password unlock"
  }
  let revision = rt.revision
  guard rt.touchid_scope() is Some(scope) &&
    @biometry.se_unwrap(cache.wrapped_kek, scope~) is Some(kek) else {
    return "ERROR Touch ID: authentication failed; use password unlock"
  }
  guard revision == rt.revision else { return "ERROR unlock: session changed" }
  let (content, snapshot, vault_keys) = open_cache(rt, scope, cache, kek) catch {
    _ =>
      return "ERROR Touch ID: cache authentication failed; use password unlock"
  }
  let (session, response) = match prepare_session(snapshot, vault_keys) {
    Ok(result) => result
    Err(reason) => return reason
  }
  // A login or revocation since startup takes precedence over the sealed copy.
  if !rt.refresh_known {
    rt.refresh_token = content.refresh
  }
  if !rt.remember_known {
    rt.remembered = content.remembered
  }
  let changed = rt.refresh_token != content.refresh ||
    rt.remembered != content.remembered
  if changed &&
    !rt.save_cache(session, kek, cache.wrapped_kek, content.synced_at) {
    session.sealing_key.wipe()
    return "ERROR Touch ID: could not persist current credentials"
  }
  rt.cache_kek = Some(kek)
  rt.last_sync = Some(content.synced_at)
  rt.activate(session)
  response
}

///|
fn control_remove_touchid(rt : AgentRuntime) -> String {
  rt.lock_and_forget_login()
  if rt.enrollment_error is Some(reason) {
    return "ERROR remove: " + reason
  }
  if rt.erase_touchid() {
    "ok"
  } else {
    "ERROR remove: Touch ID registration not fully removed"
  }
}

///|
fn prepare_session(
  sync : @api.SyncData,
  vault_keys : @vault.VaultKeys,
) -> Result[(VaultSession, String), String] {
  let sealing_key = SessionKeys::generate() catch {
    _ => return Err("ERROR unlock: session key generation failed")
  }
  let (ssh_keys, warnings) = prepare_ssh_keys(sync, vault_keys, sealing_key) catch {
    _ => {
      sealing_key.wipe()
      return Err("ERROR unlock: key sealing failed")
    }
  }
  Ok(
    (
      {
        snapshot: sync,
        vault_keys,
        sealing_key,
        ssh_keys,
        unlocked_at: now_ms(),
      },
      warnings,
    ),
  )
}

///|
fn AgentRuntime::activate(self : AgentRuntime, session : VaultSession) -> Unit {
  self.replace_active(Some({ ..session, unlocked_at: now_ms(), }))
  ignore(self.audit.record("-", "unlock", "system", "ok"))
}

///|
fn reject_online(rt : AgentRuntime, operation : String) -> String {
  rt.access_token = None
  rt.refresh_token = None
  rt.refresh_known = true
  if rt.cache_kek is Some(_) && !rt.persist_active() {
    return "ERROR " +
      operation +
      ": could not persist revocation; run mbw login again"
  }
  "ERROR " + operation + ": run mbw login again"
}

///|
/// Called with exclusive network-operation ownership. A refreshed access token is
/// not published or used for a mutation until any rotation is durably committed.
async fn online_access(
  rt : AgentRuntime,
  operation : String,
) -> Result[String, String] {
  if rt.access_token is Some(token) {
    return Ok(token)
  }
  guard rt.refresh_token is Some(refresh) else {
    return Err("ERROR " + operation + ": run mbw login first")
  }
  let revision = rt.revision
  let grant = @api.refresh_session(endpoints_of(rt.config), refresh) catch {
    _ if rt.revision != revision =>
      return Err("ERROR " + operation + ": session changed")
    @api.HttpError::RefreshRejected => return Err(reject_online(rt, operation))
    // A gateway can also return 401. Only invalid_grant confirms revocation.
    @api.HttpError::Status(401) =>
      return Err(
        "ERROR " + operation + ": check server access or run mbw login again",
      )
    _ => return Err("ERROR " + operation + ": could not refresh server session")
  }
  guard rt.revision == revision else {
    return Err("ERROR " + operation + ": session changed")
  }
  if grant.refresh_token is Some(next) {
    rt.refresh_token = Some(next)
    rt.refresh_known = true
    if !rt.persist_active() {
      rt.refresh_token = None
      return Err(
        "ERROR " +
        operation +
        ": could not persist refresh rotation; run mbw login again",
      )
    }
  }
  rt.access_token = Some(grant.access_token)
  Ok(grant.access_token)
}

///|
async fn control_sync(rt : AgentRuntime) -> String {
  if rt.touchid_cache is Some(_) && rt.active is None {
    return "ERROR sync: unlock before updating the protected cache"
  }
  let revision = rt.revision
  let (_, raw) = match online_snapshot(rt, "sync") {
    Ok(pair) => pair
    Err(reason) => return reason
  }
  let sync = full_sync(raw) catch { _ => return "ERROR sync: failed" }
  guard revision == rt.revision else { return "ERROR sync: session changed" }
  if rt.active is Some(session) {
    return match publish_sync(rt, session, sync) {
      Ok(response) => response
      Err(reason) => "ERROR sync: " + reason
    }
  }
  rt.last_sync = Some(now_ms())
  rt.revision += 1UL
  "ok"
}

///|
fn publish_sync(
  rt : AgentRuntime,
  session : VaultSession,
  sync : @api.SyncData,
) -> Result[String, String] {
  // A re-unlock may reuse the snapshot, but never the session. Reject stale
  // work before it can update or discard the current enrollment.
  guard rt.running &&
    rt.active is Some(current) &&
    physical_equal(current, session) else {
    return Err("session changed")
  }
  if !same_protected_key(current.snapshot.profile.key, sync.profile.key) {
    rt.lock()
    if !rt.erase_touchid() {
      return Err("could not remove stale Touch ID registration")
    }
    return Err("protected key changed; password unlock required")
  }
  fn failed(reason : String) -> Result[String, String] {
    guard rt.discard_stale_cache(sync) else {
      return Err("could not remove stale registration")
    }
    Err(reason)
  }
  let profile = sync.profile
  let refreshed_keys = @vault.unlock_with_user_key(
    current.vault_keys.user_key,
    profile.private_key,
    profile.organizations,
  ) catch {
    _ => return failed("invalid vault keys")
  }
  let (ssh_keys, warnings) = prepare_ssh_keys(
    sync,
    refreshed_keys,
    current.sealing_key,
  ) catch {
    _ => return failed("key sealing failed")
  }
  rt.active = Some({
    ..current,
    snapshot: sync,
    vault_keys: refreshed_keys,
    ssh_keys,
  })
  rt.last_sync = Some(now_ms())
  rt.revision += 1UL
  guard rt.persist_active() else { return failed("could not save local vault") }
  Ok(warnings)
}

///|
fn endpoints_of(cfg : @config.Config) -> @api.Endpoints {
  let base = cfg.base_url
    .strip_suffix("/")
    .map(StringView::to_owned)
    .unwrap_or(cfg.base_url)
  { api: base + "/api", identity: base + "/identity", }
}

///|
/// Load and seal SSH keys before publishing any state (shared by unlock and SYNC).
fn prepare_ssh_keys(
  sync : @api.SyncData,
  vault_keys : @vault.VaultKeys,
  sealing_key : SessionKeys,
) -> (Array[SealedSshKey], String) raise SealError {
  let result = load_ssh_keys(sync, vault_keys)
  let ssh_keys = result.keys.map(key => {
    seal_key(sealing_key, key.priv_, key.comment)
  })
  let lines = ["ok"]
  for (id, reason) in result.failed {
    lines.push("warning: \{id}: \{reason}")
  }
  (ssh_keys, lines.join("\n"))
}

///|
/// Dispatch using the active session as observed for this request.
pub fn handle_agent_request(
  rt : AgentRuntime,
  body : Bytes,
) -> @msg.AgentResponse {
  rt.check_timeout()
  guard rt.active is Some(session) else { return @msg.Failure }
  let req : @msg.AgentRequest = @msg.parse_request(body) catch {
    _ => return @msg.Failure
  }
  match req {
    RequestIdentities => {
      let _ = rt.audit.record("-", "list", "auto", "ok")
      @msg.IdentitiesAnswer(
        session.ssh_keys.map(key => (key.blob, key.comment)),
      )
    }
    SignRequest(key_blob, data, flags) =>
      sign_with_policy_and_seal(rt, session, key_blob, data, flags)
  }
}

///|
/// Authorize the public identity before unsealing, and audit the final result.
fn sign_with_policy_and_seal(
  rt : AgentRuntime,
  session : VaultSession,
  key_blob : Bytes,
  data : Bytes,
  flags : UInt32,
) -> @msg.AgentResponse {
  guard session.ssh_keys.iter().find_first(key => key.blob == key_blob)
    is Some(sk) else {
    return @msg.Failure
  }
  let fp = sk.public.fingerprint()
  if rt.policy.check(fp, @policy.Sign) is RequireApproval(_) {
    ignore(rt.audit.record(fp, "sign", "pending", "denied"))
    return @msg.Failure
  }
  let key = unseal_key(session.sealing_key, sk) catch {
    _ => {
      ignore(rt.audit.record(fp, "sign", "auto", "unseal-failed"))
      return @msg.Failure
    }
  }
  let sig = try {
    match key {
      @keys.Ed25519(seed, _) => @keys.sign_ed25519(seed, data)
      @keys.Rsa(n, e, d, _, _) => @keys.sign_rsa(n, e, d, data, flags)
    }
  } catch {
    _ => {
      ignore(rt.audit.record(fp, "sign", "auto", "sign-failed"))
      return @msg.Failure
    }
  }
  ignore(rt.audit.record(fp, "sign", "auto", "ok"))
  @msg.SignResponse(sig)
}
