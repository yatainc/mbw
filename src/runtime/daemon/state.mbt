///|
priv struct VaultSession {
  snapshot : @api.SyncData
  vault_keys : @vault.VaultKeys
  sealing_key : SessionKeys
  ssh_keys : Array[SealedSshKey]
  unlocked_at : Int64
}

///|
/// Offline enrollment survives lock, but holds no plaintext secrets or token.
#derive(ToJson, FromJson)
priv struct TouchIdCache {
  version : Int32
  wrapped_kek : String
  envelope : String
  binding : String
  marker : String
  snapshot_binding : String
  synced_at : Int64
}

///|
pub(all) struct AgentRuntime {
  config : @config.Config
  policy : @policy.Policy
  priv audit : @policy.AuditLog
  mut running : Bool
  priv mut active : VaultSession?
  priv mut access_token : String?
  priv mut refresh_token : String?
  priv mut cache_kek : Bytes?
  priv mut enrollment_error : String?
  priv mut remembered : String?
  // Server decisions in this process take precedence over an older sealed grant.
  priv mut remember_known : Bool
  priv mut refresh_known : Bool
  priv mut last_sync : Int64?
  priv mut revision : UInt64
  priv mut touchid_cache : TouchIdCache?
  priv mut touchid_path : String?
  priv mut busy : Bool
}

///|
pub fn AgentRuntime::new(config : @config.Config) -> AgentRuntime {
  {
    config,
    policy: @policy.Policy::new(),
    audit: @policy.AuditLog::new(),
    running: true,
    active: None,
    access_token: None,
    remembered: None,
    remember_known: false,
    refresh_known: false,
    refresh_token: None,
    cache_kek: None,
    enrollment_error: None,
    last_sync: None,
    revision: 0UL,
    touchid_cache: None,
    touchid_path: None,
    busy: false,
  }
}

///|
/// Replacing a session on unlock or lock retires the previous sealing key.
fn AgentRuntime::replace_active(
  self : AgentRuntime,
  next : VaultSession?,
) -> Unit {
  if self.active is Some(previous) {
    previous.sealing_key.wipe()
  }
  self.active = next
  self.revision += 1UL
}

///|
pub fn AgentRuntime::lock(self : AgentRuntime) -> Unit {
  self.cache_kek = None
  self.replace_active(None)
  let _ = self.audit.record("-", "lock", "system", "ok")
}

///|
/// STOP and unenrollment discard the login. Ordinary LOCK and timeout retain it.
fn AgentRuntime::lock_and_forget_login(self : AgentRuntime) -> Unit {
  self.lock()
  self.access_token = None
  self.refresh_token = None
  self.remembered = None
  self.refresh_known = false
  self.remember_known = false
}

///|
pub fn AgentRuntime::check_timeout(self : AgentRuntime) -> Unit {
  self.check_timeout_at(now_ms())
}

///|
fn AgentRuntime::check_timeout_at(self : AgentRuntime, now : Int64) -> Unit {
  let timeout = self.config.lock_timeout.to_int64() * 1000L
  if timeout == 0 {
    return
  }
  guard self.active is Some(session) else { return }
  if now - session.unlocked_at > timeout {
    self.lock()
  }
}
