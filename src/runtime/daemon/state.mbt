///| The daemon state machine + control socket protocol (P1.11).

///| Tracks lock/unlock state, the loaded key set, and the lock timeout.

///|
/// The daemon's state.
pub(all) struct DaemonState {
  /// Locked (no keys in memory) or unlocked (key material loaded).
  mut locked : Bool
  /// The unlocked vault key hierarchy (None when locked).
  mut vault_keys : @vault.VaultKeys?
  /// The loaded SSH key entries (empty when locked).
  mut ssh_keys : Array[VaultKey]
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
    ssh_keys: [],
    unlocked_at: 0,
    lock_timeout,
    policy: @policy.Policy::new(),
    audit: @policy.AuditLog::new(),
  }
}

///|
/// Unlock: load the key hierarchy and SSH keys into memory.
pub fn DaemonState::unlock(
  self : DaemonState,
  vault_keys : @vault.VaultKeys,
  ssh_keys : Array[VaultKey],
) -> Unit {
  self.vault_keys = Some(vault_keys)
  self.ssh_keys = ssh_keys
  self.locked = false
  self.unlocked_at = @env.now().reinterpret_as_int64()
  let _ = self.audit.record("-", "unlock", "system", "ok")
}

///|
/// Lock: drop references to key material (M6: GC language — cannot zero).
pub fn DaemonState::lock(self : DaemonState) -> Unit {
  self.vault_keys = None
  self.ssh_keys = []
  self.locked = true
  let _ = self.audit.record("-", "lock", "system", "ok")
}

///|
/// Check if the lock timeout has expired and lock if so.
pub fn DaemonState::check_timeout(self : DaemonState) -> Unit {
  if self.locked || self.lock_timeout == 0 {
    return
  }
  // S-1 fix: use Int64 to avoid Int32 overflow for large lock_timeouts
  // (e.g. lock_timeout=2592000 (30 days) * 1000 = 2.592e9 > Int32 max)
  let now_ms : Int64 = @env.now().reinterpret_as_int64()
  let elapsed_ms : Int64 = now_ms - self.unlocked_at
  let timeout_ms : Int64 = self.lock_timeout.to_int64() * 1000L
  if elapsed_ms > timeout_ms {
    self.lock()
  }
}

///| Control socket protocol: a simple line-based protocol.

///| Commands:

///|   STATUS       -> "locked" | "unlocked <n> keys"

///|   LOCK         -> "ok"

///|   LIST         -> one fingerprint per line

///|   APPROVE <id> -> "ok" | "not found"

///|
/// All commands return "ERROR <message>" on failure.
pub fn handle_control_command(state : DaemonState, command : String) -> String {
  let b = @utf8.encode(command)
  // trim
  let mut end = b.length()
  while end > 0 &&
        (b[end - 1] == b'\n' || b[end - 1] == b'\r' || b[end - 1] == b' ') {
    end = end - 1
  }
  let cmd : String = @utf8.decode(b[0:end]) catch { _ => "ERROR bad input" }
  if cmd == "STATUS" {
    if state.locked {
      "locked"
    } else {
      "unlocked \{state.ssh_keys.length()} keys"
    }
  } else if cmd == "LOCK" {
    state.lock()
    "ok"
  } else if cmd == "LIST" {
    if state.locked {
      "ERROR locked"
    } else if state.ssh_keys.length() == 0 {
      "no keys"
    } else {
      let mut lines : String = ""
      for key in state.ssh_keys {
        lines = lines + key.priv_.public().fingerprint() + "\n"
      }
      lines
    }
  } else {
    "ERROR unknown command: \{cmd}"
  }
}
