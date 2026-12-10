///|
pub async fn handle_agent_control(
  rt : AgentRuntime,
  command : String,
) -> String {
  let (cmd, rest) = match command.split_once(" ") {
    Some((verb, argument)) => (verb.to_owned(), argument.to_owned())
    None => (command, "")
  }

  match cmd {
    "PING" => "pong"
    "STATUS" => control_status(rt)
    "LOGIN" => control_login(rt, rest, None)
    "LOGIN_TOTP" | "UNLOCK_TOTP" | "TOUCHID_SETUP_TOTP" => {
      guard parse_auth_reply(rest) is Some((password, code)) else {
        return "ERROR authentication: invalid TOTP request"
      }
      if cmd == "LOGIN_TOTP" {
        control_login(rt, password, Some(code))
      } else {
        control_unlock(
          rt,
          password,
          Some(code),
          enroll=cmd == "TOUCHID_SETUP_TOTP",
        )
      }
    }
    "LOCK" =>
      if rt.unlocking {
        "ERROR lock: vault operation in progress"
      } else {
        rt.lock()
        "ok"
      }
    "TOUCHID_REMOVE" => control_remove_touchid(rt)
    "UNLOCK" => control_unlock(rt, rest, None, enroll=false)
    "TOUCHID_SETUP" => control_unlock(rt, rest, None, enroll=true)
    "TOUCHID_UNLOCK" => control_unlock_touchid(rt)
    "TOUCHID_AVAILABLE" =>
      if rt.touchid_cache is Some(_) {
        "yes"
      } else {
        "no"
      }
    "ITEM_LIST" | "ITEM_GET" =>
      control_item_read(rt, rest, list=cmd == "ITEM_LIST")
    "SYNC" if rt.writing => "ERROR sync: vault write in progress"
    "SYNC" => control_sync(rt)
    "WRITE" | "WRITE_RESOLVE" =>
      control_write(rt, rest, resolve=cmd == "WRITE_RESOLVE")
    "STOP" if rt.unlocking => "ERROR stop: vault operation in progress"
    "STOP" => {
      rt.lock()
      rt.access_token = None
      rt.remembered = None
      rt.running = false
      "ok"
    }
    _ => "ERROR unknown command"
  }
}

///|
fn control_status(rt : AgentRuntime) -> String {
  let vault = match rt.active {
    None => "locked"
    Some(session) => {
      let scope = if session.ssh_only { " (SSH only)" } else { "" }
      "unlocked \{session.ssh_keys.length()} keys \{session.snapshot.cipher_entries.length()} items\{scope}"
    }
  }
  let auth = if rt.access_token is Some(_) {
    "logged in"
  } else {
    "not logged in"
  }
  let synced = match rt.last_sync {
    Some(time) => "\{time} (Unix ms)"
    None => "never"
  }
  let touchid = if rt.touchid_cache is Some(_) {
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

  let prelogin = @api.prelogin(endpoints, cfg.email) catch {
    _ => return Err(Rejected("prelogin failed (check base_url and network)"))
  }

  let kdf : @kdf.Kdf = if prelogin.kdf == 0 {
    @kdf.Pbkdf2Sha256(prelogin.kdf_iterations)
  } else {
    let memory = match prelogin.kdf_memory {
      Some(m) => m
      None => 64
    }
    let parallelism = match prelogin.kdf_parallelism {
      Some(p) => p
      None => 4
    }
    @kdf.Argon2id(prelogin.kdf_iterations, memory, parallelism)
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
    "mbw-agent",
    totp?=code,
    remembered?,
  ) catch {
    @api.HttpError::TotpRequired => {
      rt.remembered = None
      return Err(
        if code is None {
          Challenge
        } else {
          Rejected("authenticator code rejected")
        },
      )
    }
    @api.HttpError::UnsupportedTwoFactor => {
      rt.remembered = None
      return Err(
        Rejected("server requires an unsupported two-step login method"),
      )
    }
    @api.HttpError::Status(status) =>
      return Err(Rejected("login failed (HTTP \{status})"))
    _ => return Err(Rejected("login failed"))
  }
  if token.two_factor_token is Some(value) && !value.is_empty() {
    rt.remembered = Some(value)
  }
  Ok((keys, token.access_token))
}

///|
async fn control_login(
  rt : AgentRuntime,
  password : String,
  code : String?,
) -> String {
  if rt.unlocking {
    return "ERROR login: authentication already in progress"
  }
  rt.unlocking = true
  defer {
    rt.unlocking = false
  }
  match authenticate(rt, password, code) {
    Ok((_, token)) if rt.running => {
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
  if rt.unlocking {
    return "ERROR unlock: already in progress"
  }
  rt.unlocking = true
  defer {
    rt.unlocking = false
  }
  let (keys, token) = match authenticate(rt, password, code) {
    Ok(result) => result
    Err(reason) => return reason.response("unlock")
  }
  let sync = @api.sync(endpoints_of(rt.config), token) catch {
    _ => return "ERROR unlock: sync failed"
  }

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

  if !enroll &&
    rt.touchid_cache is Some(cache) &&
    !same_protected_key(cache.snapshot.profile.key, sync.profile.key) {
    rt.lock()
    if !rt.erase_touchid() {
      return "ERROR unlock: old Touch ID registration could not be fully removed"
    }
  }
  let wrapped = if enroll {
    guard rt.touchid_scope() is Some(scope) else {
      return "ERROR enroll: no private storage"
    }
    rt.lock()
    if !rt.erase_touchid() {
      return "ERROR enroll: could not clear the prior Secure Enclave registration"
    }
    let user_key = vault_keys.user_key
    guard @biometry.se_wrap(user_key.enc_key + user_key.mac_key, scope~)
      is Some(value) else {
      ignore(rt.erase_touchid())
      return "ERROR enroll: Secure Enclave wrap failed"
    }
    Some(value)
  } else {
    rt.touchid_cache.map(cache => cache.wrapped_user_key)
  }
  let (session, response) = match
    prepare_session(sync, vault_keys, ssh_only=false) {
    Ok(result) => result
    Err(reason) => {
      if enroll {
        ignore(rt.erase_touchid())
      }
      return reason
    }
  }
  let synced_at = now_ms()
  if wrapped is Some(wrapped_user_key) {
    let cache = { wrapped_user_key, snapshot: signing_snapshot(sync), }
    if !rt.save_touchid(cache, synced_at) {
      session.sealing_key.wipe()
      if enroll {
        ignore(rt.erase_touchid())
      }
      return "ERROR unlock: could not save Touch ID registration"
    }
    rt.touchid_cache = Some(cache)
  }
  rt.access_token = Some(token)
  rt.last_sync = Some(synced_at)
  rt.activate(session)
  response
}

///|
async fn control_unlock_touchid(rt : AgentRuntime) -> String {
  if rt.unlocking {
    return "ERROR unlock: already in progress"
  }
  if rt.active is Some(_) {
    return "ERROR Touch ID: vault already unlocked"
  }
  guard rt.touchid_cache is Some(cache) else {
    return "ERROR Touch ID: not enrolled; use password unlock"
  }
  rt.unlocking = true
  defer {
    rt.unlocking = false
  }
  guard rt.touchid_scope() is Some(scope) &&
    @biometry.se_unwrap(cache.wrapped_user_key, scope~) is Some(raw_key) else {
    return "ERROR Touch ID: authentication failed; use password unlock"
  }
  let profile = cache.snapshot.profile
  let vault_keys : @vault.VaultKeys = try {
    let user_key = @vault.keyset_from_bytes(raw_key)
    if profile.organizations.is_empty() {
      { user_key, private_key: b"", org_keys: {}, }
    } else {
      @vault.unlock_with_user_key(
        user_key,
        profile.private_key,
        profile.organizations,
      )
    }
  } catch {
    _ => return "ERROR Touch ID: vault unlock failed; use password unlock"
  }
  match prepare_session(cache.snapshot, vault_keys, ssh_only=true) {
    Ok((session, response)) => {
      rt.activate(session)
      response
    }
    Err(reason) => reason
  }
}

///|
async fn control_remove_touchid(rt : AgentRuntime) -> String {
  if rt.unlocking {
    return "ERROR remove: vault operation in progress"
  }
  rt.unlocking = true
  defer {
    rt.unlocking = false
  }
  rt.lock()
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
  ssh_only~ : Bool,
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
        ssh_only,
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
async fn control_sync(rt : AgentRuntime) -> String {
  guard rt.access_token is Some(token) else {
    return "ERROR sync: run mbw login first"
  }
  let revision = rt.revision
  let sync = @api.sync(endpoints_of(rt.config), token) catch {
    @api.HttpError::Status(401) => {
      if rt.access_token == Some(token) {
        rt.access_token = None
      }
      return "ERROR sync: run mbw login again"
    }
    _ => return "ERROR sync: failed"
  }
  if !rt.running ||
    rt.unlocking ||
    rt.revision != revision ||
    rt.access_token != Some(token) {
    return "ERROR sync: session changed"
  }
  rt.unlocking = true
  defer {
    rt.unlocking = false
  }
  if rt.touchid_cache is Some(cache) &&
    !same_protected_key(cache.snapshot.profile.key, sync.profile.key) {
    rt.lock()
    if !rt.erase_touchid() {
      return "ERROR sync: old Touch ID registration could not be fully removed"
    }
    return "ERROR sync: protected key changed; password unlock required"
  }
  let status = if rt.active is Some(session) {
    apply_sync(rt, session.snapshot, session.sealing_key, sync)
  } else {
    rt.last_sync = Some(now_ms())
    rt.revision += 1UL
    "ok"
  }
  if !status.has_prefix("ERROR") && rt.touchid_cache is Some(cache) {
    let refreshed = { ..cache, snapshot: signing_snapshot(sync), }
    if !rt.save_touchid(refreshed, now_ms()) {
      if !rt.erase_touchid() {
        return "ERROR sync: could not update or remove Touch ID registration"
      }
      return "ERROR sync: could not update Touch ID registration; it was removed"
    }
    rt.touchid_cache = Some(refreshed)
  }
  status
}

///|
fn apply_sync(
  rt : AgentRuntime,
  previous : @api.SyncData,
  sealing_key : SessionKeys,
  sync : @api.SyncData,
) -> String {
  // An offline re-unlock can reuse the snapshot, but always gets a fresh sealing key.
  guard rt.running &&
    rt.active is Some(current) &&
    physical_equal(previous, current.snapshot) &&
    physical_equal(sealing_key, current.sealing_key) else {
    return "ERROR sync: session changed"
  }
  if !same_protected_key(previous.profile.key, sync.profile.key) {
    rt.touchid_cache = None
    rt.lock()
    return "ERROR sync: protected key changed; password unlock required"
  }
  let profile = sync.profile
  let refreshed_keys = @vault.unlock_with_user_key(
    current.vault_keys.user_key,
    profile.private_key,
    profile.organizations,
  ) catch {
    _ => return "ERROR sync: invalid vault keys"
  }
  let (ssh_keys, warnings) = prepare_ssh_keys(sync, refreshed_keys, sealing_key) catch {
    _ => return "ERROR sync: key sealing failed"
  }
  rt.active = Some({
    ..current,
    snapshot: sync,
    vault_keys: refreshed_keys,
    ssh_only: false,
    ssh_keys,
  })
  rt.last_sync = Some(@env.now().reinterpret_as_int64())
  rt.revision += 1UL
  warnings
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
  let ssh_keys = []
  for key in result.keys {
    ssh_keys.push(seal_key(sealing_key, key.priv_, key.comment))
  }
  (ssh_keys, format_warnings(result.failed))
}

///|
/// Format load failures as "ok\nwarning: id: reason" lines (H-5 fix).
fn format_warnings(failed : Array[(String, String)]) -> String {
  if failed.length() == 0 {
    "ok"
  } else {
    let parts : Array[String] = ["ok"]
    for (id, reason) in failed {
      parts.push("warning: \{id}: \{reason}")
    }
    // L-R3-5: join instead of manual O(n²) concatenation
    parts.join("\n")
  }
}

///|
/// Dispatch using the active session as observed for this request.
pub fn handle_agent_request(
  rt : AgentRuntime,
  body : Bytes,
) -> @msg.AgentResponse {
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

///| Sign with policy check + audit record + sealed key unseal.

///|
/// The unsealed plaintext key exists only in this function's scope.
fn sign_with_policy_and_seal(
  rt : AgentRuntime,
  session : VaultSession,
  key_blob : Bytes,
  data : Bytes,
  flags : UInt32,
) -> @msg.AgentResponse {
  for sk in session.ssh_keys {
    if sk.blob == key_blob {
      let fp = sk.public.fingerprint()
      // H-8: policy check before unsealing
      if rt.policy.check(fp, @policy.Sign) is RequireApproval(_) {
        let _ = rt.audit.record(fp, "sign", "pending", "denied")
        return @msg.Failure
      }
      let key = unseal_key(session.sealing_key, sk) catch {
        _ => {
          let _ = rt.audit.record(fp, "sign", "auto", "unseal-failed")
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
          let _ = rt.audit.record(fp, "sign", "auto", "sign-failed")
          return @msg.Failure
        }
      }
      let _ = rt.audit.record(fp, "sign", "auto", "ok")
      return @msg.SignResponse(sig)
    }
  }
  @msg.Failure
}
