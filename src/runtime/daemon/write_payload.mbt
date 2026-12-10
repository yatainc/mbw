///|
fn write_encrypted(text : String, key : @vault.KeySet) -> Json raise {
  let encrypted = @encstring.encrypt_symmetric(
    key.enc_key,
    key.mac_key,
    @encstring.random_iv(),
    @utf8.encode(text),
  )
  Json::string(encrypted.serialize())
}

///|
fn write_optional(text : String, key : @vault.KeySet) -> Json raise {
  if text == "" {
    Json::null()
  } else {
    write_encrypted(text, key)
  }
}

///|
fn write_key_field(fields : Map[String, Json], field : String) -> String? raise {
  match fields.get(field) {
    None | Some(Null) => None
    Some(String(s)) => Some(s)
    _ => fail("invalid cipher key metadata")
  }
}

///|
fn new_login(fields : Map[String, Json], key : @vault.KeySet) -> Json raise {
  let login : Map[String, Json] = Map([])
  match fields.get("user") {
    None => ()
    Some(String(user)) => login["username"] = write_optional(user, key)
    _ => fail("invalid username")
  }
  let uris : Array[Json] = []
  match fields.get("uris") {
    None => ()
    Some(Array(values)) =>
      for value in values {
        guard value is String(uri) else { fail("invalid URI") }
        uris.push({ "uri": write_encrypted(uri, key), "match": Json::null() })
      }
    _ => fail("invalid URI list")
  }
  login["uris"] = Json::array(uris)
  Json::object(login)
}

///|
fn write_cipher_body(
  req : Json,
  existing : Json?,
  owner : String,
  folder_id : String?,
  keys : @vault.VaultKeys,
  timestamp : String,
  on_public~ : (@keys.SshPublicKey) -> Unit = _ => (),
) -> Json raise {
  guard req is Object(fields) else { fail("invalid write request") }
  let (body, key) = match existing {
    Some(Object(raw)) => {
      guard raw.get("revisionDate") is Some(String(rev)) && rev != "" else {
        fail("missing cipher revision")
      }
      let key = @vault.keys_for_cipher(
        keys,
        write_key_field(raw, "organizationId"),
        write_key_field(raw, "key"),
      )
      // Copy only containers that we modify; leave opaque sync metadata untouched.
      let body = raw.copy()
      body["lastKnownRevisionDate"] = Json::string(rev)
      (body, key)
    }
    Some(_) => fail("invalid cipher")
    None => {
      guard fields.get("name") is Some(String(name)) && name != "" else {
        fail("missing cipher name")
      }
      let kind = fields.get("type").unwrap_or(1)
      let body : Map[String, Json] = {
        "name": write_encrypted(name, keys.user_key),
        "type": kind,
        "folderId": match folder_id {
          Some(id) => Json::string(id)
          None => Json::null()
        },
      }
      match kind {
        Number(1, ..) => body["login"] = new_login(fields, keys.user_key)
        Number(2, ..) => body["secureNote"] = { "type": 0 }
        Number(5, ..) => {
          guard valid_write(req, false) && write_text(req, "op") == Some("add") else {
            fail("invalid SSH key creation request")
          }
          let key = keys.user_key
          let (public, encrypted) = @keys.generate_vault_ed25519(
            key.enc_key,
            key.mac_key,
          )
          on_public(public)
          body["sshKey"] = {
            "privateKey": Json::string(encrypted.serialize()),
            "publicKey": write_encrypted(
              public.to_line("").trim_end().to_owned(),
              key,
            ),
            "keyFingerprint": write_encrypted(public.fingerprint(), key),
          }
        }
        _ => fail("unsupported cipher type")
      }
      (body, keys.user_key)
    }
  }
  body["encryptedFor"] = Json::string(owner)
  match fields.get("notes") {
    None => ()
    Some(String(notes)) => body["notes"] = write_optional(notes, key)
    _ => fail("invalid notes")
  }
  match body.get("type") {
    Some(Number(5, ..)) if existing is None => ()
    Some(Number(2, ..)) =>
      if fields.contains("password") {
        fail("secure notes do not have passwords")
      }
    Some(Number(1, ..)) =>
      match fields.get("password") {
        None => ()
        Some(String(next)) => {
          guard body.get("login") is Some(Object(original)) else {
            fail("missing login")
          }
          let login = original.copy()
          write_password(body, login, next, key, timestamp)
          body["login"] = Json::object(login)
        }
        _ => fail("invalid password")
      }
    _ => fail("unsupported cipher type")
  }
  Json::object(body)
}

///|
fn write_password(
  body : Map[String, Json],
  login : Map[String, Json],
  next : String,
  key : @vault.KeySet,
  timestamp : String,
) -> Unit raise {
  match login.get("password") {
    Some(String(old)) => {
      let plain = @encstring.EncString::parse(old).decrypt_symmetric(
        key.enc_key,
        key.mac_key,
      )
      if plain == @utf8.encode(next) {
        if next == "" {
          login["password"] = Json::null()
        }
        return
      }
      // rbw commands::edit prepends the original EncString, not a re-encryption.
      let history : Array[Json] = [
        { "password": old, "lastUsedDate": timestamp },
      ]
      match body.get("passwordHistory") {
        None | Some(Null) => ()
        Some(Array(prior)) => history.append(prior)
        _ => fail("invalid password history")
      }
      body["passwordHistory"] = Json::array(history)
    }
    None | Some(Null) => ()
    _ => fail("invalid stored password")
  }
  login["password"] = write_optional(next, key)
}

///|
fn write_folder_body(name : String, keys : @vault.VaultKeys) -> Json raise {
  guard name != "" else { fail("missing folder name") }
  { "name": write_encrypted(name, keys.user_key) }
}
