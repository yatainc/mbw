///| mbw — CLI entry point.
///| Subcommands: unlock, lock, status, list-keys, get, search, serve.
///| Wiring only — logic lives in the library packages.

fn usage() -> Unit {
  println("mbw — Bitwarden headless SSH agent")
  println("")
  println("usage: mbw <command> [options]")
  println("")
  println("commands:")
  println("  unlock         unlock the vault (password via MBW_PASSWORD)")
  println("  lock           lock the vault daemon")
  println("  status         show lock status and key count")
  println("  list-keys      list SSH key fingerprints (one-shot, no daemon needed)")
  println("  get <name>     get a vault item's secret (one-shot)")
  println("  search <term>  search vault items by name (one-shot)")
  println("  serve          start the ssh-agent daemon")
  println("  preflight      check that unlock is ready (exit 0 = ready)")
  println("  version        show version")
  println("")
  println("config: ~/.config/mbw/config.json")
  println("  base_url, email, socket_path, lock_timeout")
  println("")
  println("password sources:")
  println("  MBW_PASSWORD        environment variable")
  println("  --passwordfile <f>  first line of the file")
}

fn version() -> Unit {
  println("mbw 0.1.0 (pre-alpha)")
}

fn fail_with(msg : String) -> Unit {
  println("error: \{msg}")
}

///| Load config from the default path, with a clear error message.
///| Default config path: $HOME/.config/mbw/config.json (expand ~ ourselves
///| since @fs doesn't do shell expansion).
fn config_path() -> String {
  let home = match @env.get_env_var("HOME") {
    Some(h) => h
    None => "."
  }
  home + "/.config/mbw/config.json"
}

async fn load_config() -> @config.Config? {
  let path = config_path()
  let content = try @fs.read_text(path) catch {
    _ => {
      println("error: cannot read config \{path}")
      println("create it with:")
      println(
        "  {\"base_url\": \"http://127.0.0.1:8443\", \"email\": \"you@example.com\", \"socket_path\": \"~/.config/mbw/agent.sock\"}",
      )
      return None
    }
  }
  let j = try @json.parse(content) catch {
    _ => {
      println("error: invalid JSON in \{path}")
      return None
    }
  }
  try {
    Some(@config.parse_config(j))
  } catch {
    BadConfig(msg) => {
      println("error: \{msg}")
      None
    }
    _ => {
      println("error: config parse failed")
      None
    }
  }
}

///| Build endpoints from a config's base_url.
fn endpoints_from(cfg : @config.Config) -> @api.Endpoints {
  {
    api: cfg.base_url + "/api",
    identity: cfg.base_url + "/identity",
  }
}

///| The full one-shot flow: prelogin → KDF → login → sync → unlock.
///| Returns (sync_data, vault_keys) or None on failure.
async fn one_shot_unlock(
  cfg : @config.Config,
  password : String
) -> (@api.SyncData, @vault.VaultKeys)? {
  let endpoints = endpoints_from(cfg)

  // prelogin: get KDF params
  let prelogin = try {
    @api.prelogin(endpoints, cfg.email)
  } catch {
    _ => {
      fail_with("prelogin failed — check base_url and network")
      return None
    }
  }

  // derive keys (master, auth_hash, enc, mac)
  let kdf : @kdf.Kdf = if prelogin.kdf == 0 {
    @kdf.Pbkdf2Sha256(prelogin.kdf_iterations)
  } else {
    let memory = match prelogin.kdf_memory {
      Some(m) => m
      None => 64
    }
    let parallelism = match prelogin.kdf_parallelism {
      Some(p) => p
      None => 4
    }
    @kdf.Argon2id(prelogin.kdf_iterations, memory, parallelism)
  }
  let keys = try {
    @kdf.derive_keys(cfg.email, password, kdf)
  } catch {
    _ => {
      fail_with("KDF failed — this is a bug")
      return None
    }
  }

  // login: get access token (auth hash is base64'd)
  let auth_hash_b64 = @base64.encode(keys.auth_hash)
  let token = try {
    @api.login(endpoints, cfg.email, auth_hash_b64, "mbw-cli", None, None)
  } catch {
    @api.HttpError::Status(code, _) => {
      fail_with("login failed (HTTP \{code}) — check email/password")
      return None
    }
    _ => {
      fail_with("login failed — check email/password")
      return None
    }
  }

  // sync: get vault data
  let sync = try {
    @api.sync(endpoints, token.access_token)
  } catch {
    _ => {
      fail_with("sync failed — check token and server")
      return None
    }
  }

  // unlock: derive the full key hierarchy
  let stretched : @vault.KeySet = { enc_key: keys.enc_key, mac_key: keys.mac_key }
  let vault_keys = try {
    @vault.unlock(
      stretched,
      sync.profile.key,
      sync.profile.private_key,
      sync.profile.organizations,
    )
  } catch {
    IncorrectPassword => {
      fail_with("incorrect password")
      return None
    }
    Malformed(msg) => {
      fail_with("vault data malformed: \{msg}")
      return None
    }
  }

  Some((sync, vault_keys))
}

///| Decrypt a cipher's protected field using the vault keys.
fn decrypt_field(
  vault_keys : @vault.VaultKeys,
  entry : @api.SyncCipherEntry,
  field : String?
) -> String? {
  let enc = match field {
    Some(f) => f
    None => return None
  }
  let keyset = try {
    @vault.keys_for_cipher(vault_keys, entry.organization_id, entry.key)
  } catch {
    _ => return None
  }
  let cs = try {
    @encstring.EncString::parse(enc)
  } catch {
    _ => return None
  }
  let plain = try {
    cs.decrypt_symmetric(keyset.enc_key, keyset.mac_key)
  } catch {
    _ => return None
  }
  try {
    Some(@utf8.decode(plain))
  } catch {
    _ => None
  }
}

///| Get the display name: decrypted if available, else raw.
fn display_name(plain : String?, raw : String) -> String {
  match plain {
    Some(p) => p
    None => raw
  }
}

///| Print a one-shot item: name, username, password, note.
fn print_item(
  vault_keys : @vault.VaultKeys,
  entry : @api.SyncCipherEntry,
  show_secret : Bool
) -> Unit {
  let plain_name = decrypt_field(vault_keys, entry, Some(entry.name))
  let name = display_name(plain_name, entry.name)
  println("id:       \{entry.id}")
  println("name:     \{name}")
  println("type:     \{entry.cipher_type}")
  if entry.cipher_type == 1 {
    // login
    match decrypt_field(vault_keys, entry, entry.login_username) {
      Some(u) => println("username: \{u}")
      None => println("username: -")
    }
    if show_secret {
      match decrypt_field(vault_keys, entry, entry.login_password) {
        Some(p) => println("password: \{p}")
        None => println("password: -")
      }
    }
  }
  match decrypt_field(vault_keys, entry, entry.note) {
    Some(n) => if show_secret {
      println("note:")
      println("  \{n}")
    }
    None => ()
  }
  if entry.cipher_type == 5 {
    match decrypt_field(vault_keys, entry, entry.ssh_public_key) {
      Some(k) => println("pubkey:   \{k}")
      None => println("pubkey:   -")
    }
  }
  println("")
}

///| Read the password from MBW_PASSWORD env or fail.
fn read_password_or_fail() -> String? {
  match @env.get_env_var("MBW_PASSWORD") {
    Some(pw) => Some(pw)
    None => {
      fail_with("MBW_PASSWORD not set")
      None
    }
  }
}

///| The CLI entry point.
async fn main {
  let all_args = @env.args()
  // args[0] is the program path — skip it
  let args : Array[String] = []
  for i = 1; i < all_args.length(); i = i + 1 {
    args.push(all_args[i])
  }
  if args.length() < 1 {
    usage()
    return
  }
  let cmd = args[0]
  match cmd {
    "version" | "--version" | "-v" => version()
    "help" | "--help" | "-h" => usage()
    "unlock" => {
      let cfg = match load_config() {
        Some(c) => c
        None => return
      }
      let password = match read_password_or_fail() {
        Some(p) => p
        None => return
      }
      match one_shot_unlock(cfg, password) {
        Some((sync, _)) => {
          println("unlocked: \{sync.cipher_entries.length()} items")
          println("ssh keys: \{sync.ssh_key_entries.length()}")
          println("status: ok")
        }
        None => ()
      }
    }
    "lock" => {
      println("lock: daemon control not yet wired")
    }
    "status" => {
      println("status: daemon control not yet wired")
    }
    "list-keys" => {
      let cfg = match load_config() {
        Some(c) => c
        None => return
      }
      let password = match read_password_or_fail() {
        Some(p) => p
        None => return
      }
      match one_shot_unlock(cfg, password) {
        Some((sync, vault_keys)) => {
          let loaded = @daemon.load_ssh_keys(sync, vault_keys)
          if loaded.keys.length() == 0 {
            println("no SSH keys in vault")
            return
          }
          for key in loaded.keys {
            println("\{key.priv_.public().fingerprint()} \{key.comment}")
          }
          for (id, reason) in loaded.failed {
            println("warning: cipher \{id}: \{reason}")
          }
        }
        None => ()
      }
    }
    "get" => {
      if args.length() < 2 {
        println("usage: mbw get <name>")
        return
      }
      let name = args[1]
      let cfg = match load_config() {
        Some(c) => c
        None => return
      }
      let password = match read_password_or_fail() {
        Some(p) => p
        None => return
      }
      match one_shot_unlock(cfg, password) {
        Some((sync, vault_keys)) => {
          let mut found = false
          for entry in sync.cipher_entries {
            let plain_name = decrypt_field(vault_keys, entry, Some(entry.name))
            if plain_name == Some(name) || entry.name == name {
              found = true
              print_item(vault_keys, entry, true)
              break
            }
          }
          if! found {
            println("item not found: \{name}")
          }
        }
        None => ()
      }
    }
    "search" => {
      if args.length() < 2 {
        println("usage: mbw search <term>")
        return
      }
      let term = args[1]
      let cfg = match load_config() {
        Some(c) => c
        None => return
      }
      let password = match read_password_or_fail() {
        Some(p) => p
        None => return
      }
      match one_shot_unlock(cfg, password) {
        Some((sync, vault_keys)) => {
          let term_lower = term.to_lower()
          for entry in sync.cipher_entries {
            let plain_name = decrypt_field(vault_keys, entry, Some(entry.name))
            let search_name = display_name(plain_name, entry.name).to_lower()
            if search_name.contains(term_lower) {
              print_item(vault_keys, entry, false)
            }
          }
        }
        None => ()
      }
    }
    "serve" => {
      println("serve: use mbw-agent --socket <path>")
    }
    "preflight" => {
      let cfg = match load_config() {
        Some(c) => c
        None => return
      }
      println("config: \{cfg.base_url}")
      println("email: \{cfg.email}")
      println("socket: \{cfg.socket_path}")
      println("status: config ok — try mbw unlock")
    }
    _ => {
      println("unknown command: \{cmd}")
      usage()
    }
  }
}
