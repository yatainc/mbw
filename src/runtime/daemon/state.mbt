///|
priv struct VaultSession {
  snapshot : @api.SyncData
  vault_keys : @vault.VaultKeys
  ssh_only : Bool
  sealing_key : SessionKeys
  ssh_keys : Array[SealedSshKey]
  unlocked_at : Int64
}

///|
/// Offline enrollment survives lock, but holds no plaintext secrets or token.
#derive(ToJson, FromJson)
priv struct TouchIdCache {
  wrapped_user_key : String
  snapshot : @api.SyncData
}

///|
pub(all) struct AgentRuntime {
  config : @config.Config
  policy : @policy.Policy
  priv audit : @policy.AuditLog
  mut running : Bool
  priv mut active : VaultSession?
  priv mut access_token : String?
  // The runtime's server/account and the password grant's device ID are fixed.
  // Not part of the vault session or of the serialized Touch ID cache.
  priv mut remembered : String?
  priv mut last_sync : Int64?
  priv mut revision : UInt64
  priv mut touchid_cache : TouchIdCache?
  priv mut touchid_path : String?
  priv mut unlocking : Bool
  priv mut writing : Bool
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
    last_sync: None,
    revision: 0UL,
    touchid_cache: None,
    touchid_path: None,
    unlocking: false,
    writing: false,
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
  self.replace_active(None)
  let _ = self.audit.record("-", "lock", "system", "ok")
}

///|
pub fn AgentRuntime::check_timeout(self : AgentRuntime) -> Unit {
  self.check_timeout_at(@env.now().reinterpret_as_int64())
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
