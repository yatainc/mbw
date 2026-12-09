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
    "LOGIN" => control_login(rt, rest)
    "LOCK" =>
      if rt.unlocking {
        "ERROR lock: vault operation in progress"
      } else {
        rt.lock()
        "ok"
      }
    "TOUCHID_REMOVE" => control_remove_touchid(rt)
    "LIST" => control_list(rt)
    "UNLOCK" => control_unlock(rt, rest, enroll=false)
    "TOUCHID_SETUP" => control_unlock(rt, rest, enroll=true)
    "TOUCHID_UNLOCK" => control_unlock_touchid(rt)
    "TOUCHID_AVAILABLE" =>
      if rt.touchid_cache is Some(_) {
        "yes"
      } else {
        "no"
      }
    "PASSWORD" | "USERNAME" | "NOTE" | "GET" | "TOTP" if rt.active
      is Some(session) &&
      session.ssh_only => "ERROR SSH-only unlock; run mbw login and mbw sync"
    "PASSWORD" => control_get_field(rt, rest, "password")
    "USERNAME" => control_get_field(rt, rest, "username")
    "NOTE" => control_get_field(rt, rest, "note")
    "GET" => control_get_item(rt, rest)
    "SYNC" if rt.writing => "ERROR sync: vault write in progress"
    "SYNC" => control_sync(rt)
    "WRITE" | "WRITE_RESOLVE" =>
      control_write(rt, rest, resolve=cmd == "WRITE_RESOLVE")
    "STOP" if rt.unlocking => "ERROR stop: vault operation in progress"
    "STOP" => {
      rt.lock()
      rt.access_token = None
      rt.running = false
      "ok"
    }
    "TOTP" => control_totp(rt, rest)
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
fn control_list(rt : AgentRuntime) -> String {
  guard rt.active is Some(session) else { return "ERROR locked" }
  let lines = session.ssh_keys.map(key => {
    "\{key.public.fingerprint()} \{key.comment}"
  })
  if lines.is_empty() {
    "no keys"
  } else {
    lines.join("\n") + "\n"
  }
}

///|
async fn authenticate(
  cfg : @config.Config,
  password : String,
) -> Result[(@kdf.AccountKeys, String), String] {
  if password.is_empty() {
    return Err("no password")
  }
  let endpoints = endpoints_of(cfg)

  let prelogin = @api.prelogin(endpoints, cfg.email) catch {
    _ => return Err("prelogin failed (check base_url and network)")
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
    _ => return Err("KDF failed")
  }

  let auth_hash_b64 = @base64.encode(keys.auth_hash)
  let token = @api.login(
    endpoints,
    cfg.email,
    auth_hash_b64,
    "mbw-agent",
    None,
    None,
  ) catch {
    @api.HttpError::Status(code) => return Err("login failed (HTTP \{code})")
    _ => return Err("login failed")
  }
  Ok((keys, token.access_token))
}

///|
async fn control_login(rt : AgentRuntime, password : String) -> String {
  if rt.unlocking {
    return "ERROR login: authentication already in progress"
  }
  rt.unlocking = true
  defer {
    rt.unlocking = false
  }
  match authenticate(rt.config, password) {
    Ok((_, token)) if rt.running => {
      rt.access_token = Some(token)
      "ok"
    }
    Ok(_) => "ERROR login: agent stopping"
    Err(reason) => "ERROR login: \{reason}"
  }
}

///|
async fn control_unlock(
  rt : AgentRuntime,
  password : String,
  enroll~ : Bool,
) -> String {
  if rt.unlocking {
    return "ERROR unlock: already in progress"
  }
  rt.unlocking = true
  defer {
    rt.unlocking = false
  }
  let (keys, token) = match authenticate(rt.config, password) {
    Ok(result) => result
    Err(reason) => return "ERROR unlock: \{reason}"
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
/// PASSWORD/USERNAME/NOTE: decrypt a field of a named item.
fn control_get_field(
  rt : AgentRuntime,
  name : String,
  field : String,
) -> String {
  // High-1 fix: policy check + audit before returning any secret
  if !check_secret_access(rt, name, ReadSecret) {
    return "ERROR policy denied: \{field} \{name}"
  }
  // M-R3-2: use shared guards + find_cipher
  let (sync, vault_keys) = match unlocked_context(rt) {
    Ok(v) => v
    Err(msg) => return msg
  }
  let entry = match find_cipher(sync, vault_keys, name) {
    Some(e) => e
    None => return "ERROR item not found: \{name}"
  }
  let field_enc : String? = match field {
    "password" => entry.login_password
    "username" => entry.login_username
    "note" => entry.note
    _ => None
  }
  let value = decrypt_cipher_field(vault_keys, entry, field_enc)
  match value {
    Some(v) => {
      audit_secret_result(rt, name, ReadSecret, "ok")
      v
    }
    None => {
      audit_secret_result(rt, name, ReadSecret, "field-not-found")
      "ERROR field not found: \{field}"
    }
  }
}

///|
/// GET: full item info (multi-line).
fn control_get_item(rt : AgentRuntime, name : String) -> String {
  // High-1 fix: policy check + audit before returning item details
  if !check_secret_access(rt, name, ReadSecret) {
    return "ERROR policy denied: get \{name}"
  }
  let (sync, vault_keys) = match unlocked_context(rt) {
    Ok(v) => v
    Err(msg) => return msg
  }
  let entry = match find_cipher(sync, vault_keys, name) {
    Some(e) => e
    None => return "ERROR item not found: \{name}"
  }
  // decrypt a field, "-" when absent/undecryptable
  let dash = (field : String?) => {
    match decrypt_cipher_field(vault_keys, entry, field) {
      Some(v) => v
      None => "-"
    }
  }
  // the plain name falls back to the raw (encrypted) name
  let name_line = match
    decrypt_cipher_field(vault_keys, entry, Some(entry.name)) {
    Some(p) => p
    None => entry.name
  }
  let lines : Array[String] = [
    "id: \{entry.id}",
    "name: \{name_line}",
    "type: \{entry.cipher_type}",
  ]
  if entry.cipher_type == 1 {
    lines.push("username: \{dash(entry.login_username)}")
    lines.push("password: \{dash(entry.login_password)}")
  }
  if entry.cipher_type == 5 {
    lines.push("pubkey: \{dash(entry.ssh_public_key)}")
  }
  match decrypt_cipher_field(vault_keys, entry, entry.note) {
    Some(note_text) => lines.push("note: \{note_text}")
    None => ()
  }
  // R6-2: audit the result (GET was returning secrets without audit)
  audit_secret_result(rt, name, ReadSecret, "ok")
  lines.join("\n") + "\n"
}

///|
/// Decrypt a cipher field using the vault keys.
fn decrypt_cipher_field(
  vault_keys : @vault.VaultKeys,
  entry : @api.SyncCipherEntry,
  field : String?,
) -> String? {
  let enc = match field {
    Some(f) => f
    None => return None
  }
  let keyset = @vault.keys_for_cipher(
    vault_keys,
    entry.organization_id,
    entry.key,
  ) catch {
    _ => return None
  }
  let cs = @encstring.EncString::parse(enc) catch { _ => return None }
  let plain = cs.decrypt_symmetric(keyset.enc_key, keyset.mac_key) catch {
    _ => return None
  }
  Some(@utf8.decode(plain)) catch {
    _ => None
  }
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

///|
/// TOTP: get the current TOTP code for a named item.
fn control_totp(rt : AgentRuntime, name : String) -> String {
  // High-1 fix: policy check + audit before returning TOTP code
  if !check_secret_access(rt, name, Totp) {
    return "ERROR policy denied: totp \{name}"
  }
  // M-R3-2: use shared guards + find_cipher
  let (sync, vault_keys) = match unlocked_context(rt) {
    Ok(v) => v
    Err(msg) => return msg
  }
  let entry = match find_cipher(sync, vault_keys, name) {
    Some(e) => e
    None => return "ERROR item not found: \{name}"
  }
  // decrypt the TOTP secret
  let totp_secret = decrypt_cipher_field(vault_keys, entry, entry.login_totp)
  let secret_str = match totp_secret {
    Some(s) => s
    None => return "ERROR no TOTP secret for: \{name}"
  }
  // H-R3-3: parse as raw base32 or otpauth:// URI
  let params = parse_totp_field(secret_str) catch {
    _ => return "ERROR invalid TOTP secret"
  }
  // current unix time (seconds)
  let now_ms = @env.now()
  let now_s = now_ms / 1000UL
  let code = totp_with_period(
    params.secret,
    now_s,
    params.period,
    digits=params.digits,
  )
  // R6-2: audit the result (TOTP was returning codes without audit)
  audit_secret_result(rt, name, Totp, "ok")
  code
}

///| M-R3-2: Find a cipher by name (decrypted or raw). Shared by

///|
/// PASSWORD/USERNAME/NOTE/GET/TOTP handlers.
fn find_cipher(
  sync : @api.SyncData,
  vault_keys : @vault.VaultKeys,
  name : String,
) -> @api.SyncCipherEntry? {
  for entry in sync.cipher_entries {
    let plain_name = decrypt_cipher_field(vault_keys, entry, Some(entry.name))
    let display_name = match plain_name {
      Some(p) => p
      None => entry.name
    }
    if display_name == name || entry.name == name {
      return Some(entry)
    }
  }
  None
}

///| M-R3-2: Common guard for field-access commands. Returns

///|
/// (sync, vault_keys) or an error message.
fn unlocked_context(
  rt : AgentRuntime,
) -> Result[(@api.SyncData, @vault.VaultKeys), String] {
  match rt.active {
    None => Err("ERROR locked")
    Some(session) => Ok((session.snapshot, session.vault_keys))
  }
}

///| High-1 fix: policy check + audit for secret-field access.

///| PASSWORD/USERNAME/NOTE/GET/TOTP all go through this before

///|
/// returning any decrypted secret to the caller.
fn check_secret_access(
  rt : AgentRuntime,
  item_name : String,
  op : @policy.Operation,
) -> Bool {
  // P0-3 (H-2): policy check only. Audit is recorded by the caller
  // AFTER the operation result is known (prevents false "ok" records
  // for failed reads).
  let fp = "item:\{item_name}"
  match rt.policy.check(fp, op) {
    AutoApprove => true
    RequireApproval(_) => {
      // Policy denied — record this (denied IS the final result)
      let op_string : String = match op {
        ReadSecret => "read"
        Totp => "totp"
        _ => "unknown"
      }
      let _ = rt.audit.record(item_name, op_string, "pending", "denied")
      false
    }
  }
}

///| P0-3: Record the final result of a secret access operation.

///|
/// Called by handlers after the operation completes (success or error).
fn audit_secret_result(
  rt : AgentRuntime,
  item_name : String,
  op : @policy.Operation,
  result : String,
) -> Unit {
  let op_string : String = match op {
    ReadSecret => "read"
    Totp => "totp"
    _ => "unknown"
  }
  let _ = rt.audit.record(item_name, op_string, "auto", result)
}
