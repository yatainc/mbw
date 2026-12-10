///|
#derive(ToJson, FromJson)
priv struct Enrollment {
  version : Int32
  server : String
  email : String
  synced_at : Int64
  cache : TouchIdCache
}

///|
fn now_ms() -> Int64 {
  @env.now().reinterpret_as_int64()
}

///|
fn protected_key_marker(key : String) -> String {
  "sha256:" + @hex.encode(@kdf.protected_key_digest(key))
}

///|
fn same_protected_key(previous : String, incoming : String) -> Bool {
  previous == incoming || previous == protected_key_marker(incoming)
}

///|
fn signing_snapshot(snapshot : @api.SyncData) -> @api.SyncData {
  let ciphers : Array[@api.SyncCipherEntry] = snapshot.cipher_entries
    .filter(c => c.cipher_type == 5 && c.ssh_private_key is Some(_))
    .map(c => {
      id: c.id,
      name: "",
      cipher_type: 5,
      organization_id: c.organization_id,
      key: c.key,
      login_username: None,
      login_password: None,
      login_totp: None,
      note: None,
      ssh_private_key: c.ssh_private_key,
      ssh_public_key: None,
      ssh_fingerprint: None,
    })
  let orgs = snapshot.profile.organizations.filter(org => {
    ciphers.any(c => c.organization_id == Some(org.0))
  })
  {
    profile: {
      // Keep a rotation marker, not the value encrypted under the password-derived key.
      key: protected_key_marker(snapshot.profile.key),
      private_key: if orgs.is_empty() {
        ""
      } else {
        snapshot.profile.private_key
      },
      organizations: orgs,
    },
    cipher_entries: ciphers,
    raw: Json::null(),
  }
}

///|
fn AgentRuntime::touchid_scope(self : AgentRuntime) -> String? {
  self.touchid_path.map(path => @hex.encode(@kdf.protected_key_digest(path)))
}

///|
/// Call after acquiring the control listener so the directory and enrollment have one owner.
pub async fn AgentRuntime::load_touchid(
  self : AgentRuntime,
  control_socket : String,
) -> Unit {
  let socket = @fs.realpath(control_socket) catch { _ => return }
  let path = socket + ".touchid"
  self.touchid_path = Some(path)
  let record : Enrollment = try {
    guard @fs.kind(path, follow_symlink=false) is @fs.Regular &&
      @fs.file_size(path) <= 16 * 1024 * 1024 else {
      return
    }
    @fs.chmod(path, 0o600)
    @json.from_json(
      @json.parse(@fs.read_text(path), reject_duplicate_keys=true),
    )
  } catch {
    _ => return
  }
  if record.version == 1 &&
    record.server == self.config.base_url &&
    record.email == self.config.email {
    self.touchid_cache = Some(record.cache)
    self.last_sync = Some(record.synced_at)
  }
}

///|
async fn AgentRuntime::save_touchid(
  self : AgentRuntime,
  cache : TouchIdCache,
  synced_at : Int64,
) -> Bool {
  guard self.touchid_path is Some(path) else { return false }
  let record : Enrollment = {
    version: 1,
    server: self.config.base_url,
    email: self.config.email,
    synced_at,
    cache,
  }
  let temp = path + "." + @hex.encode(@moonseed.bytes(12, @system.source))
  try {
    let file = @fs.create(temp, allow_existing=false, permission=0o600)
    defer @fs.remove(temp, allow_missing=true)
    defer file.close()
    file.write(@utf8.encode(ToJson::to_json(record).stringify()))
    file.sync()
    @fs.rename(temp, path, replace=true)
    true
  } catch {
    _ => false
  }
}

///|
async fn AgentRuntime::erase_touchid(self : AgentRuntime) -> Bool {
  self.touchid_cache = None
  guard self.touchid_path is Some(path) && self.touchid_scope() is Some(scope) else {
    return true
  }
  @async.protect_from_cancel(() => {
    let key_removed = @biometry.se_reset(scope)
    let file_removed = try {
      @fs.remove(path, allow_missing=true)
      true
    } catch {
      _ => false
    }
    key_removed && file_removed
  })
}
