///|
/// Accept both sync field spellings without reserializing the selected item.
fn sel_field(j : Json, key : String) -> Json {
  guard j is Object(obj) else { return Json::null() }
  if obj.get(key) is Some(v) {
    return v
  }
  let pascal = key[:1].to_upper().to_owned() + key[1:].to_owned()
  obj.get(pascal).unwrap_or(Json::null())
}

///|
fn sel_text(j : Json, key : String) -> String? raise {
  match sel_field(j, key) {
    Null => None
    String(s) => Some(s)
    _ => fail("invalid selector field")
  }
}

///|
fn sel_required(j : Json, key : String) -> String raise {
  guard sel_text(j, key) is Some(s) else { fail("missing selector field") }
  s
}

///|
fn sel_rows(j : Json, key : String) -> Array[Json] raise {
  match sel_field(j, key) {
    Null => []
    Array(a) => a
    _ => fail("invalid selector list")
  }
}

///|
fn sel_plain(s : String, key : @vault.KeySet) -> String raise {
  @utf8.decode(
    @encstring.EncString::parse(s).decrypt_symmetric(key.enc_key, key.mac_key),
  ) catch {
    _ => fail("unreadable selector field")
  }
}

///|
fn sel_folders(
  raw : Json,
  keys : @vault.VaultKeys,
) -> Map[String, String] raise {
  let folders = Map([])
  for folder in sel_rows(raw, "folders") {
    if sel_field(folder, "deletedDate") != Json::null() {
      continue
    }
    let id = sel_required(folder, "id")
    guard !folders.contains(id) else { fail("duplicate folder id") }
    folders[id] = sel_plain(sel_required(folder, "name"), keys.user_key)
  }
  folders
}

///|
fn write_find_folder(
  name : String,
  raw : Json,
  keys : @vault.VaultKeys,
) -> String? raise {
  let mut found = None
  for id, folder in sel_folders(raw, keys) {
    if folder == name {
      guard found is None else { fail("ambiguous folder") }
      found = Some(id)
    }
  }
  found
}

///|
fn sel_uuid(s : String) -> String? {
  let v = if s.has_prefix("urn:uuid:") {
    s[9:].to_owned()
  } else if s.has_prefix("{") && s.has_suffix("}") {
    s[1:s.length() - 1].to_owned()
  } else {
    s
  }
  if v.length() == 36 {
    for i in [8, 13, 18, 23] {
      if v[i] != '-' {
        return None
      }
    }
  } else if v.length() != 32 || s != v {
    return None
  }
  let compact = v.replace_all(old="-", new="")
  guard compact.length() == 32 &&
    compact.iter().all(fn(c) { c.is_ascii_hexdigit() }) else {
    return None
  }
  Some(compact.to_lower())
}

///|
fn sel_url(s : String) -> @selurl.Url? {
  let u = @selurl.Url::decode(s, syntax=Whatwg) catch { _ => return None }
  match u.scheme {
    Some("https" | "http" | "ftp" | "ws" | "wss" | "file") => Some(u)
    _ => None
  }
}

///|
fn sel_host(u : @selurl.Url) -> String? {
  guard u.host is Some(h) else { return None }
  Some(
    match u.port {
      None => h
      Some(p) => "\{h}:\{p}"
    },
  )
}

///|
fn sel_uri(stored : String, mode : Json, given : @selurl.Url) -> Bool raise {
  match mode {
    Null | Number(0, ..) | Number(1, ..) => {
      guard sel_host(given) is Some(target) else { return false }
      let host = match sel_url(stored) {
        Some(u) if u.scheme == given.scheme => sel_host(u).unwrap_or(stored)
        _ => stored
      }
      host == target ||
      ((mode is Null || mode is Number(0, ..)) && target.has_suffix(".\{host}"))
    }
    Number(2, ..) => given.encode().has_prefix(stored)
    Number(3, ..) => {
      let url = given.encode()
      if given.path == "/" {
        url.trim_end(chars="/") == stored.trim_end(chars="/")
      } else {
        url == stored
      }
    }
    Number(4, ..) => {
      let re = @string.Regex(stored) catch { _ => return false }
      re.execute(given.encode()) is Some(_)
    }
    Number(5, ..) => false
    _ => fail("invalid URI match mode")
  }
}

///|
fn sel_key(item : Json, keys : @vault.VaultKeys) -> @vault.KeySet raise {
  @vault.keys_for_cipher(
    keys,
    sel_text(item, "organizationId"),
    sel_text(item, "key"),
  ) catch {
    _ => fail("cipher key unavailable")
  }
}

///|
priv struct SelMetadata {
  id : String
  title : String
  category : String
  folder : String?
  username : String?
}

///|
fn sel_metadata(
  item : Json,
  k : @vault.KeySet,
  folders : Map[String, String],
) -> SelMetadata raise {
  let category = match sel_field(item, "type") {
    Null | Number(1, ..) => "login"
    Number(2, ..) => "note"
    Number(3, ..) => "card"
    Number(4, ..) => "identity"
    Number(5, ..) => "ssh-key"
    Number(6, ..) => "bank-account"
    Number(7, ..) => "drivers-license"
    Number(8, ..) => "passport"
    _ => "unknown"
  }
  let folder = match sel_text(item, "folderId") {
    Some(id) => {
      guard folders.get(id) is Some(name) else { fail("unresolved folder") }
      Some(name)
    }
    None => None
  }
  let username = if category == "login" {
    sel_text(sel_field(item, "login"), "username").map(s => sel_plain(s, k))
  } else {
    None
  }
  {
    id: sel_required(item, "id"),
    title: sel_plain(sel_required(item, "name"), k),
    category,
    folder,
    username,
  }
}

///|
/// Keep the list/get allowlist explicit, including null folder and username.
fn SelMetadata::json(self : SelMetadata) -> Json {
  {
    "id": self.id,
    "title": self.title,
    "category": self.category,
    "folder": self.folder.map(Json::string).unwrap_or(Json::null()),
    "username": self.username.map(Json::string).unwrap_or(Json::null()),
  }
}

///|
fn item_metadata(
  item : Json,
  raw : Json,
  keys : @vault.VaultKeys,
) -> Json raise {
  sel_metadata(item, sel_key(item, keys), sel_folders(raw, keys)).json()
}

///|
priv struct SelFilter {
  user : String?
  folder : String?
  category : String?
  ignorecase : Bool
}

///|
fn sel_filter(req : Json) -> SelFilter raise {
  let ignorecase = match sel_field(req, "ignorecase") {
    Null | False => false
    True => true
    _ => fail("invalid ignorecase")
  }
  {
    user: sel_text(req, "user"),
    folder: sel_text(req, "folder"),
    category: sel_text(req, "category"),
    ignorecase,
  }
}

///|
fn SelFilter::norm(self : SelFilter, s : String) -> String {
  if self.ignorecase {
    @selucd.lower(s)
  } else {
    s
  }
}

///|
fn SelFilter::accepts(self : SelFilter, m : SelMetadata) -> Bool {
  fn matches(field : String?, filter : String?) -> Bool {
    match filter {
      None => true
      Some(term) => field is Some(v) && self.norm(v) == self.norm(term)
    }
  }
  matches(m.username, self.user) &&
  matches(m.folder, self.folder) &&
  matches(Some(m.category), self.category)
}

///|
fn item_list_metadata(
  req : Json,
  raw : Json,
  keys : @vault.VaultKeys,
) -> Json raise {
  let f = sel_filter(req)
  let name = sel_text(req, "name").map(s => f.norm(s))
  let folders = sel_folders(raw, keys)
  let rows = []
  for item in sel_rows(raw, "ciphers") {
    if sel_field(item, "deletedDate") != Json::null() {
      continue
    }
    let m = sel_metadata(item, sel_key(item, keys), folders)
    if name is Some(n) && !f.norm(m.title).contains(n) {
      continue
    }
    if f.accepts(m) {
      rows.push(m.json())
    }
  }
  Json::array(rows)
}

///|
fn write_find_cipher(
  req : Json,
  raw : Json,
  keys : @vault.VaultKeys,
) -> Json raise {
  let needle = sel_required(req, "name")
  let f = sel_filter(req)
  let items = sel_rows(raw, "ciphers").filter(fn(item) {
    sel_field(item, "deletedDate") == Json::null()
  })
  // UUIDs never fall back to titles, including when the referenced item was trashed.
  if sel_uuid(needle) is Some(id) {
    let mut found = None
    for item in items {
      if sel_uuid(sel_required(item, "id")) == Some(id) {
        guard found is None else { fail("ambiguous cipher id") }
        found = Some(item)
      }
    }
    guard found is Some(item) else { fail("no matching cipher") }
    let m = sel_metadata(item, sel_key(item, keys), sel_folders(raw, keys))
    guard f.accepts(m) else { fail("no matching cipher") }
    return item
  }
  let url = sel_url(needle)
  let folders = sel_folders(raw, keys)
  let title = f.norm(needle)
  let mut found = None
  for item in items {
    let k = sel_key(item, keys)
    let m = sel_metadata(item, k, folders)
    if !f.accepts(m) {
      continue
    }
    let mut matched = f.norm(m.title) == title
    if !matched && m.category == "login" && url is Some(u) {
      let login = sel_field(item, "login")
      for uri in sel_rows(login, "uris") {
        guard uri is Object(_) else { fail("invalid URI row") }
        guard sel_text(uri, "uri") is Some(cipher) && !cipher.is_empty() else {
          continue
        }
        let stored = sel_plain(cipher, k)
        if !stored.is_empty() && sel_uri(stored, sel_field(uri, "match"), u) {
          matched = true
          break
        }
      }
    }
    if matched {
      guard found is None else { fail("ambiguous cipher") }
      found = Some(item)
    }
  }
  guard found is Some(item) else { fail("no matching cipher") }
  item
}
