///| Extended control protocol for the mbw-agent daemon (Phase A).

///| Line-based over UDS. Each command is one line; the response is

///| one or more lines, terminated by a blank line or EOF.

///|

///| Commands:

///|   STATUS              → "locked" | "unlocked <N> keys <M> items"

///|   LOCK                → "ok"

///|   LIST                → one fingerprint per line

///|   UNLOCK <password>   → "ok" | "ERROR <reason>"

///|   PASSWORD <name>     → plaintext password (1 line) | "ERROR not found"

///|   USERNAME <name>     → username (1 line) | "ERROR not found"

///|   TOTP <name>         → "ERROR not implemented" (TOTP generation TBD)

///|   NOTE <name>         → note text (multi-line) | "ERROR not found"

///|   GET <name>          → multi-line item info

///|   SYNC                → "ok" | "ERROR <reason>"

///|   STOP                → "ok" (agent exits)

///|   PING                → "pong" (liveness check)

///| The shared runtime state for the mbw-agent daemon.

///| Holds the vault state (DaemonState), the sync cache, the agent

///|
/// key store (rebuilt on unlock), and the config.
pub(all) struct AgentRuntime {
  /// Vault lock state + key hierarchy + SSH keys.
  mut daemon : DaemonState
  /// Cached sync response (for PASSWORD/GET/NOTE). None when locked.
  mut sync : @api.SyncData?
  /// Access token for re-sync. None when locked/logged out.
  mut token : String?
  /// Sealed SSH keys — AES-256-GCM encrypted in memory (Phase D).
  /// Plaintext exists only during signature (μs window).
  mut encrypted_keys : Array[SealedSshKey]
  /// Per-unlock session key for sealing/unsealing. None when locked.
  mut session : SessionKeys?
  /// Dev-mode key store (plaintext, --key files only). Empty in vault mode.
  mut store : @agent.AgentKeyStore
  /// Server config (base_url, email, socket paths, lock_timeout).
  config : @config.Config
  /// Set to false by STOP to exit the main loop.
  mut running : Bool
  /// H-6 fix: true while an UNLOCK sequence is in flight.
  /// LOCK during UNLOCK returns an error instead of silently being
  /// overridden by the UNLOCK completing afterwards.
  mut unlocking : Bool
  /// M-8 fix: explicit dev mode (--key files, no vault).
  /// LIST/STATUS/SSH dispatch check this instead of guessing from
  /// encrypted_keys.length() (which is 0 for a vault with 0 SSH keys).
  mut dev_mode : Bool
}

///|
pub fn AgentRuntime::new(config : @config.Config) -> AgentRuntime {
  {
    daemon: DaemonState::new(config.lock_timeout),
    sync: None,
    token: None,
    encrypted_keys: [],
    session: None,
    store: @agent.AgentKeyStore::new(),
    config,
    running: true,
    unlocking: false,
    dev_mode: false,
  }
}

///| Lock: wipe session key + clear all secret state (H-3 fix).

///| This is the single place that clears secrets on lock — both the

///|
/// LOCK command and the timeout checker call this.
pub fn AgentRuntime::lock(self : AgentRuntime) -> Unit {
  self.clear_secret_state()
  self.daemon.lock() // records the audit event
}

///| Clear the secret state (session, encrypted keys, sync, token).

///|
/// Called by lock() and check_timeout().
fn AgentRuntime::clear_secret_state(self : AgentRuntime) -> Unit {
  match self.session {
    Some(s) => s.wipe()
    None => ()
  }
  self.session = None
  self.encrypted_keys = []
  self.sync = None
  self.token = None
}

///| Check timeout and clear secrets if locked (H-3 fix).

///| Wraps DaemonState::check_timeout so the caller doesn't need to

///|
/// manually watch for the locked transition.
pub fn AgentRuntime::check_timeout(self : AgentRuntime) -> Unit {
  if self.daemon.check_timeout() {
    // DaemonState::check_timeout returned true = transitioned to locked
    // (daemon.lock() already ran and recorded the audit event)
    self.clear_secret_state()
  }
}

///| Handle a single control command (async — UNLOCK/SYNC do API calls).

///| Returns the response string (may be multi-line; caller writes it

///|
/// followed by a blank line).
pub async fn handle_agent_control(
  rt : AgentRuntime,
  command : String,
) -> String {
  let b = @utf8.encode(command)
  // H-9 fix: trim only newlines (NOT spaces — passwords may have
  // trailing spaces that are part of the credential)
  let mut end = b.length()
  while end > 0 && (b[end - 1] == b'\n' || b[end - 1] == b'\r') {
    end = end - 1
  }
  let line : String = @utf8.decode(b[0:end]) catch {
    _ => return "ERROR bad input"
  }

  // Split into command + rest
  let (cmd, rest) = split_first_word(line)

  match cmd {
    "PING" => "pong"
    "STATUS" => control_status(rt)
    "LOCK" =>
      if rt.unlocking {
        "ERROR lock: unlock in progress"
      } else {
        AgentRuntime::lock(rt)
        "ok"
      }
    "LIST" =>
      if rt.daemon.locked {
        "ERROR locked"
      } else if rt.dev_mode {
        // M-8: dev mode — keys from the plaintext store
        if rt.store.entries.length() == 0 {
          "no keys"
        } else {
          let lines : Array[String] = []
          for entry in rt.store.entries {
            lines.push("\{entry.key.public().fingerprint()} \{entry.comment}")
          }
          lines.join("\n") + "\n"
        }
      } else if rt.encrypted_keys.length() == 0 {
        "no keys"
      } else {
        let lines : Array[String] = []
        for sk in rt.encrypted_keys {
          lines.push("\{sk.public.fingerprint()} \{sk.comment}")
        }
        lines.join("\n") + "\n"
      }
    "UNLOCK" => control_unlock(rt, rest)
    "PASSWORD" => control_get_field(rt, rest, "password")
    "USERNAME" => control_get_field(rt, rest, "username")
    "NOTE" => control_get_field(rt, rest, "note")
    "GET" => control_get_item(rt, rest)
    "SYNC" => control_sync(rt)
    "STOP" => {
      rt.running = false
      "ok"
    }
    "TOTP" => control_totp(rt, rest)
    _ => "ERROR unknown command: \{cmd}"
  }
}

///|
/// STATUS response.
fn control_status(rt : AgentRuntime) -> String {
  if rt.daemon.locked {
    "locked"
  } else if rt.dev_mode {
    // L-R3-14: don't compute items in dev mode
    "unlocked \{rt.store.entries.length()} dev keys"
  } else {
    let items = match rt.sync {
      Some(s) => s.cipher_entries.length()
      None => 0
    }
    "unlocked \{rt.encrypted_keys.length()} keys \{items} items"
  }
}

///|
/// UNLOCK: derive keys from password, login, sync, load SSH keys.
async fn control_unlock(rt : AgentRuntime, password : String) -> String {
  if rt.unlocking {
    return "ERROR unlock: already in progress"
  }
  rt.unlocking = true
  defer {
    rt.unlocking = false
    ()
  }
  if password.length() == 0 {
    return "ERROR unlock: no password"
  }
  let cfg = rt.config
  let endpoints = endpoints_of(cfg)

  // prelogin: get KDF params
  let prelogin = @api.prelogin(endpoints, cfg.email) catch {
    _ => return "ERROR unlock: prelogin failed (check base_url and network)"
  }

  // derive keys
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
    _ => return "ERROR unlock: KDF failed"
  }

  // login
  let auth_hash_b64 = @base64.encode(keys.auth_hash)
  let token = @api.login(
    endpoints,
    cfg.email,
    auth_hash_b64,
    "mbw-agent",
    None,
    None,
  ) catch {
    @api.HttpError::Status(code, _) =>
      return "ERROR unlock: login failed (HTTP \{code})"
    _ => return "ERROR unlock: login failed"
  }

  // sync
  let sync = @api.sync(endpoints, token.access_token) catch {
    _ => return "ERROR unlock: sync failed"
  }

  // vault unlock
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

  // load SSH keys
  let result = load_ssh_keys(sync, vault_keys)
  // generate session key + seal SSH keys (Phase D: in-memory encryption)
  let session = SessionKeys::generate() catch {
    _ => return "ERROR unlock: session key generation failed"
  }
  let enc_keys = seal_all(session, result.keys) catch {
    _ => return "ERROR unlock: key sealing failed"
  }
  // update runtime state
  rt.daemon.unlock(vault_keys)
  rt.sync = Some(sync)
  rt.token = Some(token.access_token)
  rt.encrypted_keys = enc_keys
  rt.session = Some(session)

  format_warnings(result.failed)
}

///|
/// SYNC: re-fetch vault data using the stored token.
async fn control_sync(rt : AgentRuntime) -> String {
  if rt.daemon.locked {
    return "ERROR locked"
  }
  let token = match rt.token {
    Some(t) => t
    None => return "ERROR sync: no token"
  }
  let endpoints = endpoints_of(rt.config)
  let sync = @api.sync(endpoints, token) catch {
    _ => return "ERROR sync: failed"
  }

  // re-load SSH keys with existing vault keys
  let vault_keys = match rt.daemon.vault_keys {
    Some(vk) => vk
    None => return "ERROR sync: no vault keys"
  }
  let result = load_ssh_keys(sync, vault_keys)
  // re-seal SSH keys with the existing session key (M-R3-1: use seal_all)
  let session = match rt.session {
    Some(s) => s
    None => return "ERROR sync: no session"
  }
  let enc_keys = seal_all(session, result.keys) catch {
    _ => return "ERROR sync: key sealing failed"
  }
  rt.sync = Some(sync)
  rt.encrypted_keys = enc_keys
  "ok"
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
  let mut out : String = ""
  out = out + "id: \{entry.id}\n"
  let plain_name = decrypt_cipher_field(vault_keys, entry, Some(entry.name))
  let display_name = match plain_name {
    Some(p) => p
    None => entry.name
  }
  out = out + "name: \{display_name}\n"
  out = out + "type: \{entry.cipher_type}\n"
  if entry.cipher_type == 1 {
    let u = decrypt_cipher_field(vault_keys, entry, entry.login_username)
    let u_str : String = match u {
      Some(v) => v
      None => "-"
    }
    out = out + "username: \{u_str}\n"
    let p = decrypt_cipher_field(vault_keys, entry, entry.login_password)
    let p_str : String = match p {
      Some(v) => v
      None => "-"
    }
    out = out + "password: \{p_str}\n"
  }
  if entry.cipher_type == 5 {
    let pk = decrypt_cipher_field(vault_keys, entry, entry.ssh_public_key)
    let pk_str : String = match pk {
      Some(v) => v
      None => "-"
    }
    out = out + "pubkey: \{pk_str}\n"
  }
  let n = decrypt_cipher_field(vault_keys, entry, entry.note)
  if n is Some(note_text) {
    out = out + "note: \{note_text}\n"
  }
  // R6-2: audit the result (GET was returning secrets without audit)
  audit_secret_result(rt, name, ReadSecret, "ok")
  out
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
/// Split a line into the first word and the rest.
fn split_first_word(line : String) -> (String, String) {
  let b = @utf8.encode(line)
  let mut i = 0
  while i < b.length() && b[i] != b' ' {
    i = i + 1
  }
  let word : String = @utf8.decode(b[0:i]) catch { _ => line }
  let rest : String = if i < b.length() {
    // skip the space
    @utf8.decode(b[i + 1:]) catch {
      _ => ""
    }
  } else {
    ""
  }
  (word, rest)
}

///|
/// Derive endpoints from config (H-5 fix: single construction point).
fn endpoints_of(cfg : @config.Config) -> @api.Endpoints {
  { api: cfg.base_url + "/api", identity: cfg.base_url + "/identity", }
}

///|
/// Seal SSH keys with a session key (H-5 fix: shared between unlock/sync).
fn seal_all(
  session : SessionKeys,
  keys : Array[VaultKey],
) -> Array[SealedSshKey] raise SealError {
  let out : Array[SealedSshKey] = []
  for key in keys {
    let sk = seal_key(session, key.priv_, key.comment) catch {
      _ => raise KeyError("key sealing failed")
    }
    out.push(sk)
  }
  out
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

///| Handle an SSH agent protocol request using sealed keys (M-10 fix:

///| moved from cmd layer to daemon — enforces the "unseal → sign →

///|
/// discard" invariant and wires policy/audit into the sign path H-8).
pub fn handle_agent_request(
  rt : AgentRuntime,
  body : Bytes,
) -> @msg.AgentResponse {
  // L-R3-6: early return instead of Option + match unwrapping
  let req : @msg.AgentRequest = @msg.parse_request(body) catch {
    _ => return @msg.Failure
  }
  match req {
    RequestIdentities => {
      // audit: list operation
      let _ = rt.daemon.audit.record("-", "list", "auto", "ok")
      @msg.IdentitiesAnswer(encrypted_identities(rt))
    }
    SignRequest(key_blob, data, flags) =>
      sign_with_policy_and_seal(rt, key_blob, data, flags)
  }
}

///|
/// Identities from sealed keys (public key + comment — not sensitive).
fn encrypted_identities(rt : AgentRuntime) -> Array[(Bytes, String)] {
  let out : Array[(Bytes, String)] = []
  for sk in rt.encrypted_keys {
    out.push((sk.blob, sk.comment))
  }
  out
}

///| Sign with policy check + audit record + sealed key unseal.

///|
/// The unsealed plaintext key exists only in this function's scope.
fn sign_with_policy_and_seal(
  rt : AgentRuntime,
  key_blob : Bytes,
  data : Bytes,
  flags : UInt32,
) -> @msg.AgentResponse {
  let session = match rt.session {
    Some(s) => s
    None => return @msg.Failure
  }
  for sk in rt.encrypted_keys {
    if sk.blob == key_blob {
      let fp = sk.public.fingerprint()
      // H-8: policy check before unsealing
      match rt.daemon.policy.check(fp, @policy.Sign) {
        AutoApprove => {
          // unseal (plaintext exists only here)
          let key = unseal_key(session, sk) catch {
            _ => {
              let _ = rt.daemon.audit.record(
                fp, "sign", "auto", "unseal-failed",
              )
              return @msg.Failure
            }
          }
          // sign
          let sig : Bytes = match key {
            @keys.Ed25519(seed, _a) =>
              @keys.sign_ed25519(seed, data) catch {
                _ => {
                  let _ = rt.daemon.audit.record(
                    fp, "sign", "auto", "sign-failed",
                  )
                  return @msg.Failure
                }
              }
            @keys.Rsa(n, e, d, _p, _q) =>
              @keys.sign_rsa(n, e, d, data, flags) catch {
                _ => {
                  let _ = rt.daemon.audit.record(
                    fp, "sign", "auto", "sign-failed",
                  )
                  return @msg.Failure
                }
              }
          }
          // H-8: audit the successful sign
          let _ = rt.daemon.audit.record(fp, "sign", "auto", "ok")
          return @msg.SignResponse(sig)
        }
        RequireApproval(_) => {
          // H-8: audit the denied sign
          let _ = rt.daemon.audit.record(fp, "sign", "pending", "denied")
          return @msg.Failure
        }
      }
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
  if rt.daemon.locked {
    return Err("ERROR locked")
  }
  match (rt.sync, rt.daemon.vault_keys) {
    (Some(s), Some(vk)) => Ok((s, vk))
    (None, _) => Err("ERROR no sync data")
    _ => Err("ERROR no vault keys")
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
  match rt.daemon.policy.check(fp, op) {
    AutoApprove => true
    RequireApproval(_) => {
      // Policy denied — record this (denied IS the final result)
      let op_string : String = match op {
        ReadSecret => "read"
        Totp => "totp"
        _ => "unknown"
      }
      let _ = rt.daemon.audit.record(item_name, op_string, "pending", "denied")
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
  let _ = rt.daemon.audit.record(item_name, op_string, "auto", result)
}
