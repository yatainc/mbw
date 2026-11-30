///| The daemon state machine (P1.11).

///| Tracks lock/unlock state, the vault key hierarchy, and the lock timeout.

///|

///| C-3 fix: DaemonState no longer holds SSH keys (plaintext) —

///| the AgentRuntime holds sealed (encrypted) keys instead.

///| Dev mode keys live in AgentRuntime.store.

///|
/// The daemon's state.
pub(all) struct DaemonState {
  /// Locked (no keys in memory) or unlocked (key material loaded).
  mut locked : Bool
  /// The unlocked vault key hierarchy (None when locked).
  mut vault_keys : @vault.VaultKeys?
  /// Milliseconds since epoch when the vault was unlocked (0 = never).
  ///| M4 fix: @env.now() returns ms, not seconds. lock_timeout is in
  ///| seconds, so we compare with lock_timeout * 1000.
  mut unlocked_at : Int64
  /// Lock timeout in seconds (0 = never auto-lock).
  lock_timeout : Int32
  /// The policy.
  policy : @policy.Policy
  /// The audit log.
  audit : @policy.AuditLog
}

///|
pub fn DaemonState::new(lock_timeout : Int32) -> DaemonState {
  {
    locked: true,
    vault_keys: None,
    unlocked_at: 0,
    lock_timeout,
    policy: @policy.Policy::new(),
    audit: @policy.AuditLog::new(),
  }
}

///| Unlock: record the vault key hierarchy and set the timestamp.

///|
/// SSH keys are NOT stored here (C-3) — they live encrypted in AgentRuntime.
pub fn DaemonState::unlock(
  self : DaemonState,
  vault_keys : @vault.VaultKeys,
) -> Unit {
  self.vault_keys = Some(vault_keys)
  self.locked = false
  self.unlocked_at = @env.now().reinterpret_as_int64()
  let _ = self.audit.record("-", "unlock", "system", "ok")
}

///|
/// Lock: drop references to key material (M6: GC language — cannot zero).
pub fn DaemonState::lock(self : DaemonState) -> Unit {
  self.vault_keys = None
  self.locked = true
  let _ = self.audit.record("-", "lock", "system", "ok")
}

///| H-R3-1 fix: dev-mode unlock that sets unlocked_at correctly.

///| Without this, the timeout checker sees elapsed = now - 0 >

///|
/// lock_timeout and auto-locks after ~1 second.
pub fn DaemonState::unlock_dev(self : DaemonState) -> Unit {
  self.locked = false
  self.unlocked_at = @env.now().reinterpret_as_int64()
  let _ = self.audit.record("-", "unlock", "system", "dev-mode")
}

///| Check if the lock timeout has expired. Returns true if this call

///|
/// transitioned to locked (M-13 fix: caller uses this to clear secrets).
pub fn DaemonState::check_timeout(self : DaemonState) -> Bool {
  if self.locked || self.lock_timeout == 0 {
    return false
  }
  // S-1 fix: use Int64 to avoid Int32 overflow for large lock_timeouts
  let now_ms : Int64 = @env.now().reinterpret_as_int64()
  let elapsed_ms : Int64 = now_ms - self.unlocked_at
  let timeout_ms : Int64 = self.lock_timeout.to_int64() * 1000L
  if elapsed_ms > timeout_ms {
    self.lock()
    return true
  }
  false
}
