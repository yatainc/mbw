///|
const CACHE_VERSION = 2

///|
const DEVICE_ID = "mbw-agent"

///|
#derive(ToJson, FromJson)
priv struct CacheContent {
  version : Int32
  server : String
  email : String
  device : String
  scope : String
  synced_at : Int64
  user_key : String
  snapshot : Json
  refresh : String?
  remembered : String?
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
fn AgentRuntime::touchid_scope(self : AgentRuntime) -> String? {
  self.touchid_path.map(path => @hex.encode(@kdf.protected_key_digest(path)))
}

///|
fn AgentRuntime::binding(self : AgentRuntime, scope : String) -> String {
  protected_key_marker(
    ToJson::to_json([
      "mbw-cache-v\{CACHE_VERSION}",
      self.config.base_url,
      self.config.email,
      DEVICE_ID,
      scope,
    ]).stringify(),
  )
}

///|
/// Preserve unknown server fields, without retaining a password-verification artifact.
fn cache_snapshot(snapshot : @api.SyncData) -> Json raise {
  guard snapshot.raw is Object(fields) else { fail("missing snapshot") }
  let replacements : Map[String, String] = Map([])
  for field in ["profile", "Profile"] {
    if fields.get(field) is Some(Object(profile)) {
      for key in ["key", "Key"] {
        if profile.get(key) is Some(String(value)) &&
          !value.is_empty() &&
          !value.has_prefix("sha256:") {
          replacements[value] = protected_key_marker(value)
        }
      }
    }
  }
  // A server extension may repeat the protected key under another field.
  // Redact exact aliases too, without dropping the rest of that extension.
  // Stabilize the snapshot digest during redaction. Array order is significant.
  fn normalize(j : Json) -> Json {
    match j {
      String(value) => replacements.get(value).map(Json::string).unwrap_or(j)
      Array(values) => Json::array(values.map(normalize))
      Object(obj) => {
        let keys = obj.keys().to_array()
        keys.sort()
        let out = Map([])
        for k in keys {
          out[k] = normalize(obj[k])
        }
        Json::object(out)
      }
      _ => j
    }
  }
  normalize(snapshot.raw)
}

///|
fn full_sync(raw : Json) -> @api.SyncData raise {
  let parsed = @api.parse_sync(raw)
  { ..parsed, raw, }
}

///|
fn seal_cache(
  rt : AgentRuntime,
  scope : String,
  kek : Bytes,
  wrapped : String,
  sync : @api.SyncData,
  user_key : @vault.KeySet,
  synced_at : Int64,
) -> TouchIdCache raise {
  let keys = @vault.keyset_from_bytes(kek)
  let content : CacheContent = {
    version: CACHE_VERSION,
    server: rt.config.base_url,
    email: rt.config.email,
    device: DEVICE_ID,
    scope,
    synced_at,
    snapshot: cache_snapshot(sync),
    user_key: @base64.encode(user_key.enc_key + user_key.mac_key),
    refresh: rt.refresh_token,
    remembered: rt.remembered,
  }
  let envelope = @encstring.encrypt_symmetric(
    keys.enc_key,
    keys.mac_key,
    @encstring.random_iv(),
    @utf8.encode(ToJson::to_json(content).stringify()),
  ).serialize()
  let binding = rt.binding(scope)
  let marker = if sync.profile.key.has_prefix("sha256:") {
    sync.profile.key
  } else {
    protected_key_marker(sync.profile.key)
  }
  {
    version: CACHE_VERSION,
    binding,
    wrapped_kek: wrapped,
    envelope,
    marker: protected_key_marker(binding + marker),
    synced_at,
    snapshot_binding: protected_key_marker(
      binding + content.snapshot.stringify(),
    ),
  }
}

///|
fn open_cache(
  rt : AgentRuntime,
  scope : String,
  cache : TouchIdCache,
  kek : Bytes,
) -> (CacheContent, @api.SyncData, @vault.VaultKeys) raise {
  let keys = @vault.keyset_from_bytes(kek)
  let plaintext = @encstring.EncString::parse(cache.envelope).decrypt_symmetric(
    keys.enc_key,
    keys.mac_key,
  )
  let content : CacheContent = @json.from_json(
    @json.parse(@utf8.decode(plaintext), reject_duplicate_keys=true),
  )
  guard content.version == CACHE_VERSION &&
    cache.version == CACHE_VERSION &&
    content.scope == scope &&
    content.server == rt.config.base_url &&
    content.email == rt.config.email &&
    content.device == DEVICE_ID &&
    cache.binding == rt.binding(scope) &&
    content.synced_at == cache.synced_at &&
    cache.snapshot_binding ==
    protected_key_marker(cache.binding + content.snapshot.stringify()) else {
    fail("binding mismatch")
  }
  let sync = full_sync(content.snapshot)
  guard sync.profile.key.has_prefix("sha256:") &&
    cache.marker == protected_key_marker(cache.binding + sync.profile.key) else {
    fail("profile mismatch")
  }
  let user = @vault.keyset_from_bytes(@base64.decode(content.user_key))
  let vault = @vault.unlock_with_user_key(
    user,
    sync.profile.private_key,
    sync.profile.organizations,
  )
  (content, sync, vault)
}

///|
let legacy_error = "legacy Touch ID registration; use the old CLI to run mbw touchid disable first"

///|
pub async fn AgentRuntime::load_touchid(
  self : AgentRuntime,
  control_socket : String,
) -> Unit {
  let socket = @fs.realpath(control_socket) catch { _ => return }
  let path = socket + ".touchid"
  self.touchid_path = Some(path)
  let bytes = @utf8.encode(path)
  let data = cache_read(bytes, bytes.length())
  if data.is_empty() {
    return
  }
  self.enrollment_error = Some(
    "invalid, unsafe, or mismatched Touch ID registration",
  )
  try {
    let j = @json.parse(@utf8.decode(data), reject_duplicate_keys=true)
    if j is { "version": Number(1, ..), .. } {
      self.enrollment_error = Some(legacy_error)
      return
    }
    let cache : TouchIdCache = @json.from_json(j)
    guard cache.version == CACHE_VERSION &&
      self.touchid_scope() is Some(scope) &&
      cache.binding == self.binding(scope) else {
      return
    }
    self.touchid_cache = Some(cache)
    self.last_sync = Some(cache.synced_at)
    self.enrollment_error = None
  } catch {
    _ => ()
  }
}

///|
fn AgentRuntime::change_cache(
  self : AgentRuntime,
  next : TouchIdCache?,
) -> Bool {
  guard self.touchid_path is Some(path) && self.enrollment_error is None else {
    return false
  }
  let bytes = @utf8.encode(path)
  let disk = cache_read(bytes, bytes.length())
  let matches = match self.touchid_cache {
    Some(cache) =>
      try
        @json.parse(@utf8.decode(disk), reject_duplicate_keys=true) ==
        ToJson::to_json(cache)
      catch {
        _ => false
      }
    None => disk.is_empty()
  }
  if !matches {
    self.enrollment_error = Some(
      "Touch ID registration changed on disk; restart the agent",
    )
    return false
  }
  // Keep the native create/replace/unlink convention at the storage boundary.
  let (mode, data) = match next {
    None => (2, b"")
    Some(cache) => {
      let mode = if self.touchid_cache is None { 0 } else { 1 }
      (mode, @utf8.encode(ToJson::to_json(cache).stringify()))
    }
  }
  let result = cache_change(bytes, bytes.length(), data, data.length(), mode)
  if result < 0 {
    self.enrollment_error = Some(
      "registration durability uncertain; restart the agent",
    )
  }
  guard result == 1 else { return false }
  self.touchid_cache = next
  true
}

///|
fn AgentRuntime::save_cache(
  self : AgentRuntime,
  session : VaultSession,
  kek : Bytes,
  wrapped : String,
  synced_at : Int64,
) -> Bool {
  guard self.touchid_scope() is Some(scope) else { return false }
  let cache = seal_cache(
    self,
    scope,
    kek,
    wrapped,
    session.snapshot,
    session.vault_keys.user_key,
    synced_at,
  ) catch {
    _ => return false
  }
  self.change_cache(Some(cache))
}

///|
fn AgentRuntime::persist_active(self : AgentRuntime) -> Bool {
  guard self.touchid_cache is Some(cache) else { return true }
  guard self.active is Some(session) && self.cache_kek is Some(kek) else {
    return false
  }
  self.save_cache(
    session,
    kek,
    cache.wrapped_kek,
    self.last_sync.unwrap_or(now_ms()),
  )
}

///|
// A failed publication does not revoke an unchanged snapshot. An observed change
// must not reappear via an old offline enrollment, even if the update failed.
fn AgentRuntime::discard_stale_cache(
  self : AgentRuntime,
  sync : @api.SyncData,
) -> Bool {
  guard self.touchid_cache is Some(old) else { return true }
  let same = try
    old.snapshot_binding ==
    protected_key_marker(old.binding + cache_snapshot(sync).stringify())
  catch {
    _ => false
  }
  if same {
    return true
  }
  self.lock()
  self.erase_touchid()
}

///|
fn AgentRuntime::erase_touchid(self : AgentRuntime) -> Bool {
  self.cache_kek = None
  guard self.enrollment_error is None else { return false }
  if self.touchid_path is Some(_) && !self.change_cache(None) {
    self.enrollment_error = Some("could not remove Touch ID registration")
    self.touchid_cache = None
    return false
  }
  self.touchid_cache = None
  true
}
