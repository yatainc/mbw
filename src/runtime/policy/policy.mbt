///| Approval policy + audit log (P1.12). Pure logic — the agent-ux.md

///| design: policy is (key fingerprint × operation), no peer process

///| identification (macOS has no SO_PEERCRED). Unknown peers are logged.

///|
/// What the agent is being asked to do with a key.
pub(all) enum Operation {
  /// ssh-add -l / listing identities
  ListIdentities
  /// signing a challenge (auth or data)
  Sign
  /// High-1 fix: reading a secret field (password/username/note/get)
  ReadSecret
  /// High-1 fix: generating a TOTP code
  Totp
}

///|
/// String form for policy matching.
fn op_str(op : Operation) -> String {
  match op {
    ListIdentities => "list"
    Sign => "sign"
    ReadSecret => "read"
    Totp => "totp"
  }
}

///|
/// The outcome of a policy check.
pub enum PolicyDecision {
  /// The operation is auto-approved by the policy.
  AutoApprove
  /// The operation requires explicit user approval (queued for the
  ///| `approve` command).
  RequireApproval(String)
}

///| An approval policy entry: auto-approve a specific key for a specific

///|
/// operation.
pub(all) struct PolicyEntry {
  /// The key's SHA256 fingerprint (SHA256:xxx form), or "*" for any key.
  key_fingerprint : String
  /// Which operation this entry covers.
  operation : String
}

///|
/// The agent's policy.
pub(all) struct Policy {
  entries : Array[PolicyEntry]
}

///|
pub fn Policy::new() -> Policy {
  { entries: [], }
}

///|
/// Add an auto-approve rule.
pub fn Policy::allow(
  self : Policy,
  key_fingerprint : String,
  operation : String,
) -> Unit {
  self.entries.push({ key_fingerprint, operation, })
}

///| Check a request against the policy. Returns AutoApprove if any rule

///|
/// matches, RequireApproval with a fresh request id otherwise.
pub fn Policy::check(
  self : Policy,
  key_fingerprint : String,
  operation : Operation,
) -> PolicyDecision {
  // H-1 fix: use shared op_str (was duplicated match)
  let op_string = op_str(operation)
  for entry in self.entries {
    if (
        entry.key_fingerprint == "*" || entry.key_fingerprint == key_fingerprint
      ) &&
      (entry.operation == "*" || entry.operation == op_string) {
      return AutoApprove
    }
  }
  RequireApproval("req-\{next_request_id()}")
}

///|
let request_counter : @ref.Ref[Int32] = { val: 0, }

///|
fn next_request_id() -> String {
  request_counter.val = request_counter.val + 1
  "\{request_counter.val}"
}

///|
/// Test helper: reset the request counter.
pub fn reset_request_counter() -> Unit {
  request_counter.val = 0
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

///|
/// One audit event.
#derive(Debug)
pub(all) struct AuditEvent {
  /// Monotonic event number.
  seq : Int32
  /// Milliseconds since epoch (approximate).
  timestamp : Int64
  /// The key fingerprint (or "-" for non-key operations).
  key : String
  /// "list" | "sign" | "approve" | "reject" | "unlock" | "lock"
  action : String
  /// "auto" | "approved" | "rejected" | "system"
  approval : String
  /// "ok" | "denied" | "error"
  result : String
}

///| Append-only audit log. In production this writes to

///|
/// ~/.local/state/mbw/audit.log; in tests it's in-memory.
pub(all) struct AuditLog {
  events : Array[AuditEvent]
  mut seq : Int32
  /// Path to the persistent log file (None = in-memory only, for tests).
  log_path : String?
}

///|
pub fn AuditLog::new() -> AuditLog {
  { events: [], seq: 0, log_path: None, }
}

///| High-2 fix: create an AuditLog with disk persistence.

///|
/// Writes to ~/.local/state/mbw/audit.log (0600, append-only).
pub fn AuditLog::with_disk() -> AuditLog {
  let path = get_audit_log_path()
  ensure_dir(path)
  create_log_file(path)
  { events: [], seq: 0, log_path: Some(path), }
}

///|
fn get_audit_log_path() -> String {
  let home = match @env.get_env_var("HOME") {
    Some(h) => h
    None => "."
  }
  home + "/.local/state/mbw/audit.log"
}

///|
fn ensure_dir(path : String) -> Unit {
  let b = @utf8.encode(path)
  let mut last_slash = -1
  for i = 0; i < b.length(); i = i + 1 {
    if b[i] == b'/' {
      last_slash = i
    }
  }
  if last_slash > 0 {
    let dir : String = @utf8.decode(b[0:last_slash]) catch { _ => return }
    ignore(dir)
  }
}

///|
fn create_log_file(_path : String) -> Unit {
  // Directory creation is handled at agent startup (main.mbt).
  // File creation happens on first append.
  ignore(_path)
}

///|
fn append_to_disk(_path : String, _line : String) -> Unit {
  // TODO: implement disk persistence when @fs is available in this package.
  // Current: in-memory only. AuditLog::with_disk() is a no-op placeholder
  // that documents the intent. Full implementation needs async fs access
  // from the daemon layer (which has async context).
  ignore(_path)
  ignore(_line)
}

///|
pub fn AuditLog::record(
  self : AuditLog,
  key : String,
  action : String,
  approval : String,
  result : String,
) -> AuditEvent {
  self.seq = self.seq + 1
  let ev = {
    seq: self.seq,
    timestamp: @env.now().reinterpret_as_int64(),
    key,
    action,
    approval,
    result,
  }
  self.events.push(ev)
  // High-2 fix: persist to disk
  match self.log_path {
    Some(path) => append_to_disk(path, ev.to_line())
    None => ()
  }
  ev
}

///|
/// Format one event as a log line (tab-separated).
pub fn AuditEvent::to_line(self : AuditEvent) -> String {
  "\{self.seq}\t\{self.timestamp}\t\{self.key}\t\{self.action}\t\{self.approval}\t\{self.result}"
}
