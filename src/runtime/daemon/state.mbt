///|
/// All live vault material. The access token is absent after offline unlock.
priv struct VaultSession {
  snapshot : @api.SyncData
  vault_keys : @vault.VaultKeys
  token : String?
  sealing_key : SessionKeys
  ssh_keys : Array[SealedSshKey]
  unlocked_at : Int64
}

///|
/// Offline enrollment survives lock, but holds no plaintext secrets or token.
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
  priv mut touchid_cache : TouchIdCache?
  priv mut unlocking : Bool
}

///|
pub fn AgentRuntime::new(config : @config.Config) -> AgentRuntime {
  {
    config,
    policy: @policy.Policy::new(),
    audit: @policy.AuditLog::new(),
    running: true,
    active: None,
    touchid_cache: None,
    unlocking: false,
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
