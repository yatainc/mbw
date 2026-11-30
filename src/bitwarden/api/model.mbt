///| Bitwarden wire types and parsers (P1.8/P1.9). Mirrors rbw `src/api.rs`.

///| JSON models use the same field names; the response parser accepts both

///| PascalCase and camelCase (Bitwarden servers have used both — rbw's

///| `rename`/`alias` pairs).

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
  if j is Object(obj) {
    for k in keys {
      match obj.get(k) {
        Some(v) => return Some(v)
        None => continue
      }
    }
    None
  } else {
    None
  }
}

///|
fn int_field(j : Json, keys : Array[String]) -> Int32? {
  match field(j, keys) {
    Some(v) => if v is Number(n, ..) { Some(n.to_int()) } else { None }
    None => None
  }
}

///|
fn int_opt_field(j : Json, keys : Array[String]) -> Int32? {
  match field(j, keys) {
    Some(v) => if v is Number(n, ..) { Some(n.to_int()) } else { None }
    None => None
  }
}

///|
fn string_field(j : Json, keys : Array[String]) -> String? {
  match field(j, keys) {
    Some(v) => if v is String(s) { Some(s) } else { None }
    None => None
  }
}

///|
fn string_opt_field(j : Json, keys : Array[String]) -> String? {
  match field(j, keys) {
    Some(v) => if v is String(s) { Some(s) } else { None }
    None => None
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
/// Parse a prelogin response.
pub fn parse_prelogin(j : Json) -> PreloginRes raise ApiError {
  let kdf = match int_field(j, ["Kdf", "kdf"]) {
    Some(v) => v
    None => raise MissingField("Kdf")
  }
  if kdf != 0 && kdf != 1 {
    raise Unsupported("Kdf type \{kdf}")
  }
  {
    kdf,
    kdf_iterations: match int_field(j, ["KdfIterations", "kdfIterations"]) {
      Some(v) => v
      None => raise MissingField("KdfIterations")
    },
    kdf_memory: int_opt_field(j, ["KdfMemory", "kdfMemory"]),
    kdf_parallelism: int_opt_field(j, ["KdfParallelism", "kdfParallelism"]),
  }
}

///|
/// `POST /identity/connect/token` (password grant) response.
#derive(Debug)
pub(all) struct TokenRes {
  access_token : String
  refresh_token : String
  /// The profile's protectedSymmetricKey (EncString).
  key : String
}

///|
pub fn parse_token(j : Json) -> TokenRes raise ApiError {
  {
    access_token: match string_field(j, ["access_token"]) {
      Some(v) => v
      None => raise MissingField("access_token")
    },
    refresh_token: match string_field(j, ["refresh_token"]) {
      Some(v) => v
      None => raise MissingField("refresh_token")
    },
    key: match string_field(j, ["Key", "key"]) {
      Some(v) => v
      None => raise MissingField("Key")
    },
  }
}

///|
/// An SSH key cipher entry, as carried in the sync response.
#derive(Debug)
pub(all) struct SyncSshKeyEntry {
  id : String
  name : String
  organization_id : String?
  /// EncString-protected item key, when the cipher has one.
  key : String?
  /// EncString-protected OpenSSH private key text.
  private_key : String?
  /// EncString-protected OpenSSH public key line.
  public_key : String?
  /// EncString-protected fingerprint (as stored).
  fingerprint : String?
}

///| A vault cipher entry (any type). For SSH keys (type 5), the ssh_key

///|
/// field is populated. For logins (type 1), login fields are populated.
#derive(Debug)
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
#derive(Debug)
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
  profile : SyncProfile
  ssh_key_entries : Array[SyncSshKeyEntry]
  /// All cipher entries (including SSH keys) for CLI access.
  cipher_entries : Array[SyncCipherEntry]
}

///|
pub fn parse_sync(j : Json) -> SyncData raise ApiError {
  let profile_j = match field(j, ["Profile", "profile"]) {
    Some(v) => v
    None => raise MissingField("Profile")
  }
  let profile = {
    key: match string_field(profile_j, ["Key", "key"]) {
      Some(v) => v
      None => raise MissingField("Profile.Key")
    },
    private_key: match string_field(profile_j, ["PrivateKey", "privateKey"]) {
      Some(v) => v
      None => raise MissingField("Profile.PrivateKey")
    },
    organizations: [],
  }
  let profile = profile
  match field(profile_j, ["Organizations", "organizations"]) {
    Some(orgs) =>
      if orgs is Array(arr) {
        for org in arr {
          let id = match string_field(org, ["Id", "id"]) {
            Some(v) => v
            None => raise MissingField("Organization.Id")
          }
          let key = match string_field(org, ["Key", "key"]) {
            Some(v) => v
            None => raise MissingField("Organization.Key")
          }
          profile.organizations.push((id, key))
        }
      }
    None => ()
  }
  let ciphers_j = match field(j, ["Ciphers", "ciphers"]) {
    Some(v) => v
    None => raise MissingField("Ciphers")
  }
  if !(ciphers_j is Array(_)) {
    raise BadResponse("Ciphers is not an array")
  }
  let cipher_arr : Array[Json] = match ciphers_j {
    Array(arr) => arr
    _ => abort("unreachable")
  }
  let entries : Array[SyncSshKeyEntry] = []
  let cipher_entries : Array[SyncCipherEntry] = []
  for cipher in cipher_arr {
    // deleted ciphers are skipped (rbw: deleted_date is Some -> None)
    // Only skip if deletedDate has an actual (non-null) value
    if field(cipher, ["DeletedDate", "deletedDate"]) is Some(String(_)) {
      continue
    }
    let cipher_type = match int_field(cipher, ["Type", "type"]) {
      Some(v) => v
      None => continue // no type = malformed, skip
    }
    let id = match string_field(cipher, ["Id", "id"]) {
      Some(v) => v
      None => raise MissingField("Cipher.Id")
    }
    let name = match string_field(cipher, ["Name", "name"]) {
      Some(v) => v
      None => raise MissingField("Cipher.Name")
    }
    let org_id = string_opt_field(cipher, ["OrganizationId", "organizationId"])
    let item_key = string_opt_field(cipher, ["Key", "key"])

    // Extract login fields (type 1)
    let login_j = field(cipher, ["Login", "login"])
    let (login_username, login_password, login_totp) : (
      String?,
      String?,
      String?,
    ) = match login_j {
      Some(lj) => {
        let u = string_opt_field(lj, ["Username", "username"])
        let p = string_opt_field(lj, ["Password", "password"])
        let t = string_opt_field(lj, ["Totp", "totp"])
        (u, p, t)
      }
      None => (None, None, None)
    }

    // Extract note (all types can have notes)
    let note = string_opt_field(cipher, ["Notes", "notes"])

    // Extract SSH key fields (type 5)
    let ssh_key = field(cipher, ["SshKey", "sshKey"])
    let (ssh_priv, ssh_pub, ssh_fp) : (String?, String?, String?) = match
      ssh_key {
      Some(sk) => {
        let p = string_opt_field(sk, ["PrivateKey", "privateKey"])
        let pub_k = string_opt_field(sk, ["PublicKey", "publicKey"])
        let fp = string_opt_field(sk, [
          "KeyFingerprint", "keyFingerprint", "Fingerprint", "fingerprint",
        ])
        (p, pub_k, fp)
      }
      None => (None, None, None)
    }

    cipher_entries.push({
      id,
      name,
      cipher_type,
      organization_id: org_id,
      key: item_key,
      login_username,
      login_password,
      login_totp,
      note,
      ssh_private_key: ssh_priv,
      ssh_public_key: ssh_pub,
      ssh_fingerprint: ssh_fp,
    })

    // SSH key entries for the agent
    if cipher_type == 5 {
      let ssh_key = match field(cipher, ["SshKey", "sshKey"]) {
        Some(v) => v
        None => continue
      }
      entries.push({
        id,
        name,
        organization_id: org_id,
        key: item_key,
        private_key: string_opt_field(ssh_key, ["PrivateKey", "privateKey"]),
        public_key: string_opt_field(ssh_key, ["PublicKey", "publicKey"]),
        fingerprint: string_opt_field(ssh_key, [
          "KeyFingerprint", "keyFingerprint", "Fingerprint", "fingerprint",
        ]),
      })
    }
  }
  { profile, ssh_key_entries: entries, cipher_entries, }
}
