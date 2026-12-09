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
priv struct SelCandidate {
  item : Json
  name : String
  user : String?
  folder : String?
  uri_match : Bool
}

///|
fn write_find_cipher(
  req : Json,
  raw : Json,
  keys : @vault.VaultKeys,
) -> Json raise {
  let needle = sel_required(req, "name")
  let user = sel_text(req, "user")
  let folder = sel_text(req, "folder")
  let ignorecase = match sel_field(req, "ignorecase") {
    Null => false
    True => true
    False => false
    _ => fail("invalid ignorecase")
  }
  let items = sel_rows(raw, "ciphers").filter(fn(item) {
    sel_field(item, "deletedDate") == Json::null()
  })
  // A UUID hit bypasses filters and unrelated entries, but not its own key check.
  if sel_uuid(needle) is Some(id) {
    let mut found = None
    for item in items {
      if sel_uuid(sel_required(item, "id")) == Some(id) {
        guard found is None else { fail("ambiguous cipher id") }
        let _ = sel_plain(sel_required(item, "name"), sel_key(item, keys))
        found = Some(item)
      }
    }
    if found is Some(item) {
      return item
    }
  }
  let url = sel_url(needle)
  let folders = sel_folders(raw, keys)
  // Never discard an unreadable entry: it might have won or tied this lookup.
  let candidates : Array[SelCandidate] = []
  for item in items {
    let k = sel_key(item, keys)
    let login = match sel_field(item, "type") {
      Null | Number(1, ..) => sel_field(item, "login")
      _ => Json::null()
    }
    let folder_name = match sel_text(item, "folderId") {
      Some(id) => {
        guard folders.get(id) is Some(name) else { fail("unresolved folder") }
        Some(name)
      }
      None => None
    }
    let mut uri_match = false
    if url is Some(u) {
      for uri in sel_rows(login, "uris") {
        if sel_uri(
            sel_plain(sel_required(uri, "uri"), k),
            sel_field(uri, "match"),
            u,
          ) {
          uri_match = true
        }
      }
    }
    candidates.push({
      item,
      name: sel_plain(sel_required(item, "name"), k),
      user: sel_text(login, "username").map(s => sel_plain(s, k)),
      folder: folder_name,
      uri_match,
    })
  }
  for exact in [true, false] {
    fn matches(field : String, term : String) -> Bool {
      let f = if ignorecase { @selucd.lower(field) } else { field }
      let t = if ignorecase { @selucd.lower(term) } else { term }
      if exact {
        f == t
      } else {
        f.contains(t)
      }
    }
    let all = candidates.filter(fn(c) {
      (if url is Some(_) { c.uri_match } else { matches(c.name, needle) }) &&
      (match user {
        None => true
        Some(u) => c.user is Some(v) && matches(v, u)
      }) &&
      (match folder {
        None => true
        Some(f) => c.folder is Some(v) && matches(v, f)
      })
    })
    let strict_user = all.filter(c => user is Some(_) || c.user is None)
    let strict_folder = all.filter(c => folder is Some(_) || c.folder is None)
    let strict = strict_user.filter(c => folder is Some(_) || c.folder is None)
    if strict is [c] {
      return c.item
    }
    // Neither single-axis preference wins a tie against the other.
    if strict_user is [c] && strict_folder.length() != 1 {
      return c.item
    }
    if strict_folder is [c] && strict_user.length() != 1 {
      return c.item
    }
    if all is [c] {
      return c.item
    }
    if !exact && !all.is_empty() {
      fail("ambiguous cipher")
    }
  }
  fail("no matching cipher")
}
