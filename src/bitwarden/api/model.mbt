///|
/// `POST /identity/accounts/prelogin` response.
#derive(Debug)
pub(all) struct PreloginRes {
  /// 0 = PBKDF2, 1 = Argon2id
  kdf : Int32
  kdf_iterations : Int32
  kdf_memory : Int32?
  kdf_parallelism : Int32?
}

///|
fn field(j : Json, keys : Array[String]) -> Json? {
  // Bitwarden has used both PascalCase and camelCase. Keep alias priority.
  guard j is Object(obj) else { return None }
  for key in keys {
    if obj.get(key) is Some(value) {
      return Some(value)
    }
  }
  None
}

///|
fn int_field(j : Json, keys : Array[String]) -> Int32? {
  match field(j, keys) {
    Some(Number(n, ..)) => Some(n.to_int())
    _ => None
  }
}

///|
fn string_field(j : Json, keys : Array[String]) -> String? {
  match field(j, keys) {
    Some(String(s)) => Some(s)
    _ => None
  }
}

///|
pub suberror ApiError {
  /// JSON did not match the expected shape.
  BadResponse(String)
  /// A required field was missing.
  MissingField(String)
  /// An unknown KDF type or other unsupported value.
  Unsupported(String)
}

///|
fn[T] required(name : String, value : T?) -> T raise ApiError {
  guard value is Some(v) else { raise MissingField(name) }
  v
}

///|
pub fn parse_prelogin(j : Json) -> PreloginRes raise ApiError {
  let kdf = required("Kdf", int_field(j, ["Kdf", "kdf"]))
  if kdf != 0 && kdf != 1 {
    raise Unsupported("Kdf type \{kdf}")
  }
  {
    kdf,
    kdf_iterations: required(
      "KdfIterations",
      int_field(j, ["KdfIterations", "kdfIterations"]),
    ),
    kdf_memory: int_field(j, ["KdfMemory", "kdfMemory"]),
    kdf_parallelism: int_field(j, ["KdfParallelism", "kdfParallelism"]),
  }
}

///|
/// `POST /identity/connect/token` (password grant) response.
#derive(Debug)
pub(all) struct TokenRes {
  access_token : String
  refresh_token : String
  two_factor_token : String?
  /// The profile's protectedSymmetricKey (EncString).
  key : String
}

///|
pub fn parse_token(j : Json) -> TokenRes raise ApiError {
  {
    access_token: required("access_token", string_field(j, ["access_token"])),
    two_factor_token: string_field(j, ["TwoFactorToken", "twoFactorToken"]),
    refresh_token: required("refresh_token", string_field(j, ["refresh_token"])),
    key: required("Key", string_field(j, ["Key", "key"])),
  }
}

///| A vault cipher entry (any type). For SSH keys (type 5), the ssh_key

///|
/// field is populated. For logins (type 1), login fields are populated.
#derive(Debug, ToJson, FromJson)
pub(all) struct SyncCipherEntry {
  id : String
  name : String
  /// Cipher type: 1=Login, 2=SecureNote, 3=Card, 4=Identity, 5=SshKey
  cipher_type : Int32
  organization_id : String?
  /// EncString-protected item key, when the cipher has one.
  key : String?
  /// EncString-protected fields (per type). None = not set.
  login_username : String?
  login_password : String?
  login_totp : String?
  note : String?
  /// SSH key specific fields.
  ssh_private_key : String?
  ssh_public_key : String?
  ssh_fingerprint : String?
}

///|
/// The sync response profile.
#derive(Debug, ToJson, FromJson)
pub(all) struct SyncProfile {
  /// protectedSymmetricKey (EncString).
  key : String
  /// protectedPrivateKey (EncString).
  private_key : String
  /// (org id, protected org key) pairs.
  organizations : Array[(String, String)]
}

///|
/// The parts of the sync response mbw consumes.
#derive(Debug)
pub(all) struct SyncData {
  raw : Json
  profile : SyncProfile
  /// All cipher entries (including SSH keys) for CLI access.
  cipher_entries : Array[SyncCipherEntry]
}

///|
// Keep the v1 enrollment wire format. In particular, never serialize the online search index.
#derive(ToJson, FromJson)
priv struct StoredSnapshot {
  profile : SyncProfile
  cipher_entries : Array[SyncCipherEntry]
}

///|
pub impl ToJson for SyncData with fn to_json(self) {
  let stored : StoredSnapshot = {
    profile: self.profile,
    cipher_entries: self.cipher_entries,
  }
  ToJson::to_json(stored)
}

///|
pub impl @json.FromJson for SyncData with fn from_json(value, path) {
  let stored : StoredSnapshot = @json.from_json(value, path~)
  {
    profile: stored.profile,
    cipher_entries: stored.cipher_entries,
    raw: Json::null(),
  }
}

///|
pub fn parse_sync(j : Json) -> SyncData raise ApiError {
  let p = required("Profile", field(j, ["Profile", "profile"]))
  let profile : SyncProfile = {
    key: required("Profile.Key", string_field(p, ["Key", "key"])),
    private_key: required(
      "Profile.PrivateKey",
      string_field(p, ["PrivateKey", "privateKey"]),
    ),
    organizations: [],
  }
  if field(p, ["Organizations", "organizations"]) is Some(Array(orgs)) {
    for org in orgs {
      let id = required("Organization.Id", string_field(org, ["Id", "id"]))
      let key = required("Organization.Key", string_field(org, ["Key", "key"]))
      profile.organizations.push((id, key))
    }
  }
  guard required("Ciphers", field(j, ["Ciphers", "ciphers"]))
    is Array(cipher_arr) else {
    raise BadResponse("Ciphers is not an array")
  }
  let cipher_entries : Array[SyncCipherEntry] = []
  for cipher in cipher_arr {
    // A null deletion date is still a live item.
    if field(cipher, ["DeletedDate", "deletedDate"]) is Some(String(_)) {
      continue
    }
    guard int_field(cipher, ["Type", "type"]) is Some(cipher_type) else {
      continue
    }
    let login = field(cipher, ["Login", "login"]).unwrap_or(Json::null())
    let ssh = field(cipher, ["SshKey", "sshKey"]).unwrap_or(Json::null())
    cipher_entries.push({
      id: required("Cipher.Id", string_field(cipher, ["Id", "id"])),
      name: required("Cipher.Name", string_field(cipher, ["Name", "name"])),
      cipher_type,
      organization_id: string_field(cipher, ["OrganizationId", "organizationId"]),
      key: string_field(cipher, ["Key", "key"]),
      login_username: string_field(login, ["Username", "username"]),
      login_password: string_field(login, ["Password", "password"]),
      login_totp: string_field(login, ["Totp", "totp"]),
      note: string_field(cipher, ["Notes", "notes"]),
      ssh_private_key: string_field(ssh, ["PrivateKey", "privateKey"]),
      ssh_public_key: string_field(ssh, ["PublicKey", "publicKey"]),
      ssh_fingerprint: string_field(ssh, [
        "KeyFingerprint", "keyFingerprint", "Fingerprint", "fingerprint",
      ]),
    })
  }
  let raw : Json = {
    "ciphers": Json::array(cipher_arr),
    "folders": field(j, ["folders", "Folders"]).unwrap_or(Json::array([])),
  }
  { profile, cipher_entries, raw, }
}
