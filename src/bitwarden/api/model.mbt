///| Bitwarden wire types and parsers (P1.8/P1.9). Mirrors rbw `src/api.rs`.
///| JSON models use the same field names; the response parser accepts both
///| PascalCase and camelCase (Bitwarden servers have used both — rbw's
///| `rename`/`alias` pairs).


///| `POST /identity/accounts/prelogin` response.
#derive(Debug)
pub(all) struct PreloginRes {
  ///| 0 = PBKDF2, 1 = Argon2id
  kdf : Int
  kdf_iterations : Int
  kdf_memory : Int?
  kdf_parallelism : Int?
}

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

fn int_field(j : Json, keys : Array[String]) -> Int? {
  match field(j, keys) {
    Some(v) => if v is Number(n, ..) { Some(n.to_int()) } else { None }
    None => None
  }
}

fn int_opt_field(j : Json, keys : Array[String]) -> Int? {
  match field(j, keys) {
    Some(v) => if v is Number(n, ..) { Some(n.to_int()) } else { None }
    None => None
  }
}

fn string_field(j : Json, keys : Array[String]) -> String? {
  match field(j, keys) {
    Some(v) => if v is String(s) { Some(s) } else { None }
    None => None
  }
}

fn string_opt_field(j : Json, keys : Array[String]) -> String? {
  match field(j, keys) {
    Some(v) => if v is String(s) { Some(s) } else { None }
    None => None
  }
}

pub suberror ApiError {
  ///| JSON did not match the expected shape.
  BadResponse(String)
  ///| A required field was missing.
  MissingField(String)
  ///| An unknown KDF type or other unsupported value.
  Unsupported(String)
}

///| Parse a prelogin response.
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

///| `POST /identity/connect/token` (password grant) response.
#derive(Debug)
pub(all) struct TokenRes {
  access_token : String
  refresh_token : String
  ///| The profile's protectedSymmetricKey (EncString).
  key : String
}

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

///| An SSH key cipher entry, as carried in the sync response.
#derive(Debug)
pub(all) struct SyncSshKeyEntry {
  id : String
  name : String
  organization_id : String?
  ///| EncString-protected item key, when the cipher has one.
  key : String?
  ///| EncString-protected OpenSSH private key text.
  private_key : String?
  ///| EncString-protected OpenSSH public key line.
  public_key : String?
  ///| EncString-protected fingerprint (as stored).
  fingerprint : String?
}

///| The sync response profile.
#derive(Debug)
pub(all) struct SyncProfile {
  ///| protectedSymmetricKey (EncString).
  key : String
  ///| protectedPrivateKey (EncString).
  private_key : String
  ///| (org id, protected org key) pairs.
  organizations : Array[(String, String)]
}

///| The parts of the sync response mbw consumes.
#derive(Debug)
pub(all) struct SyncData {
  profile : SyncProfile
  ssh_key_entries : Array[SyncSshKeyEntry]
}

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
  if! (ciphers_j is Array(_)) {
    raise BadResponse("Ciphers is not an array")
  }
  let cipher_arr : Array[Json] = match ciphers_j {
    Array(arr) => arr
    _ => abort("unreachable")
  }
  let entries : Array[SyncSshKeyEntry] = []
  for cipher in cipher_arr {
    // deleted ciphers are skipped (rbw: deleted_date is Some -> None)
    // Only skip if deletedDate has an actual (non-null) value
    if (field(cipher, ["DeletedDate", "deletedDate"])) is Some(String(_)) {
      continue
    }
    let ssh_key = match field(cipher, ["SshKey", "sshKey"]) {
      Some(v) => v
      None => continue
    }
    entries.push({
      id: match string_field(cipher, ["Id", "id"]) {
        Some(v) => v
        None => raise MissingField("Cipher.Id")
      },
      name: match string_field(cipher, ["Name", "name"]) {
        Some(v) => v
        None => raise MissingField("Cipher.Name")
      },
      organization_id: string_opt_field(cipher, ["OrganizationId", "organizationId"]),
      key: string_opt_field(cipher, ["Key", "key"]),
      private_key: string_opt_field(ssh_key, ["PrivateKey", "privateKey"]),
      public_key: string_opt_field(ssh_key, ["PublicKey", "publicKey"]),
      fingerprint: string_opt_field(ssh_key, ["KeyFingerprint", "keyFingerprint", "Fingerprint", "fingerprint"]),
    })
  }
  { profile, ssh_key_entries: entries }
}
