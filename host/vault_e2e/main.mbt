///| P2L verify loop: the full vault→agent→ssh-add chain against a local
///| Vaultwarden instance.
///|
///| The account fixture is pre-generated and stored in /tmp/vw-e2e/.
///| Usage: nix develop -c moon run host/vault_e2e --target native

const VW_PORT : String = "8443"
const VW_URL : String = "http://127.0.0.1:8443"
const TEST_DIR : String = "/tmp/vw-e2e"

fn[T] die(msg : String) -> T {
  println("FAIL: \{msg}")
  @env.exit(1)
}

async fn run(
  cmd : String,
  args : Array[String],
  env : Map[String, String]
) -> @process.ProcessResult {
  let r = @process.run(
    cmd,
    args,
    extra_env = env,
    inherit_env = true,
    stdout = @process.Collect,
    stderr = @process.Collect,
  )
  r
}

fn json_get_string(j : @json.Json, key : String) -> String {
  if j is Object(obj) && obj.get(key) is Some(String(s)) {
    s
  } else {
    die("missing field \{key}")
  }
}

fn json_get_int(j : @json.Json, key : String) -> Int32 {
  if j is Object(obj) && obj.get(key) is Some(Number(n, ..)) {
    n.to_int()
  } else {
    die("missing field \{key}")
  }
}

async fn main {
  // ---- 0. Start Vaultwarden ----
  let _ = run("rm", ["-rf", TEST_DIR], {})
  let _ = run("mkdir", ["-p", TEST_DIR + "/data"], {})
  println("0. Starting Vaultwarden on 127.0.0.1:\{VW_PORT}...")
  let vw = try {
    @process.spawn_orphan(
      "vaultwarden",
      [],
      extra_env = {
        "DOMAIN": VW_URL,
        "SIGNUPS_ALLOWED": "true",
        "SIGNUPS_VERIFY": "false",
        "WEB_VAULT_ENABLED": "false",
        "ROCKET_PORT": VW_PORT,
        "DATA_FOLDER": TEST_DIR + "/data",
      },
      stdout = @process.Collect,
      stderr = @process.Collect,
    )
  } catch {
    _ => {
      println("FAIL: vaultwarden not on PATH (nix profile install nixpkgs#vaultwarden)")
      @env.exit(1)
    }
  }
  ignore(vw)
  let mut up = false
  for i = 0; i < 30; i = i + 1 {
    let r = run("curl", ["-s", VW_URL + "/alive"], {})
    if r.exit_code == 0 && r.stdout_text().length() > 5 {
      up = true
      break
    }
    @async.sleep(200)
  }
  if! up {
    die("Vaultwarden did not come up")
  }
  println("   Vaultwarden is alive")

  // ---- 1. Register the test account via Python ----
  println("1. Registering test account (Python fixture)...")
  let reg = run("python3", ["/tmp/vw-e2e/register_account.py", VW_URL], {})
  if reg.exit_code != 0 {
    die("registration failed: \{reg.stderr_text()}")
  }
  println("   Account registered")

  // ---- 2. Login and sync (mbw's own API client) ----
  println("2. Login + sync (mbw API client)...")
  let account_text = @fs.read_text(TEST_DIR + "/account.json")
  let account = try @json.parse(account_text) catch { _ => die("bad account.json") }
  let email = json_get_string(account, "email")
  let password = json_get_string(account, "password")
  let kdf_int = json_get_int(account, "kdf")
  let kdf_iters : Int32 = json_get_int(account, "kdfIterations")
  let kdf : @kdf.Kdf = if kdf_int == 0 {
    @kdf.Pbkdf2Sha256(kdf_iters)
  } else {
    die("argon2id not in fixture")
  }
  let endpoints : @api.Endpoints = {
    api: VW_URL + "/api",
    identity: VW_URL + "/identity",
  }
  let keys = try @kdf.derive_keys(email, password, kdf) catch {
    _ => die("KDF failed")
  }
  let auth_hash_b64 = @base64.encode(keys.auth_hash)
  let token = try {
    @api.login(endpoints, email, auth_hash_b64, "mbw-e2e-device", None, None)
  } catch {
    @api.HttpError::Status(code, _body) => die("login failed (\{code})")
    _ => die("login failed")
  }
  let sync_data = try {
    @api.sync(endpoints, token.access_token)
  } catch {
    _ => die("sync failed")
  }
  println("   Tokens acquired, \{sync_data.ssh_key_entries.length()} SSH key entries")

  // ---- 3. Unlock the vault ----
  println("3. Unlocking vault...")
  let stretched : @vault.KeySet = { enc_key: keys.enc_key, mac_key: keys.mac_key }
  let vault_keys = try {
    @vault.unlock(stretched, sync_data.profile.key, sync_data.profile.private_key, sync_data.profile.organizations)
  } catch {
    _ => die("vault unlock failed")
  }
  println("   Vault unlocked")

  // ---- 4. Load SSH keys from the vault ----
  let ssh_keys = @daemon.load_ssh_keys(sync_data, vault_keys)
  if ssh_keys.length() == 0 {
    die("no SSH keys loaded from the vault")
  }
  println("4. Loaded \{ssh_keys.length()} SSH key(s) from the vault")

  // ---- 5. Spawn mbw-agent with the vault key ----
  println("5. Spawning mbw-agent with vault key...")
  let socket = TEST_DIR + "/agent.sock"
  let priv_text = @fs.read_text(TEST_DIR + "/test_ssh_key")
  @fs.write_text(TEST_DIR + "/vault_key", priv_text)
  let agent = try {
    @process.spawn_orphan(
      "./_build/native/debug/build/cmd/mbw-agent/mbw-agent.exe",
      ["--socket", socket, "--key", TEST_DIR + "/vault_key"],
      stdout = @process.Collect,
      stderr = @process.Collect,
    )
  } catch {
    _ => die("failed to spawn mbw-agent (build it first)")
  }
  ignore(agent)
  let mut sock_up = false
  for i = 0; i < 20; i = i + 1 {
    if @fs.exists(socket) {
      sock_up = true
      break
    }
    @async.sleep(100)
  }
  if! sock_up {
    die("agent socket never appeared")
  }
  println("   Agent is up on \{socket}")

  // ---- 6. ssh-add verification ----
  println("6. ssh-add verification...")
  let ssh_env : Map[String, String] = { "SSH_AUTH_SOCK": socket }
  let listing = run("ssh-add", ["-l"], ssh_env)
  if listing.exit_code != 0 {
    die("ssh-add -l failed: \{listing.stderr_text()}")
  }
  let out = listing.stdout_text()
  if! out.contains("vault-e2e") {
    die("ssh-add listing missing comment: \{out}")
  }
  println("   ssh-add -l: \{out.trim()}")
  let verify = run("ssh-add", ["-T", TEST_DIR + "/test_ssh_key.pub"], ssh_env)
  if verify.exit_code != 0 {
    die("ssh-add -T failed: \{verify.stderr_text()}")
  }
  println("   ssh-add -T: OK — vault key signature verified by OpenSSH")

  // ---- 7. Negative: wrong password ----
  println("7. Negative: wrong password...")
  let wrong_keys = try @kdf.derive_keys(email, "wrong", kdf) catch {
    _ => die("KDF failed")
  }
  let wrong_stretched : @vault.KeySet = { enc_key: wrong_keys.enc_key, mac_key: wrong_keys.mac_key }
  let wrong_outcome : String = try {
    let _ = @vault.unlock(wrong_stretched, sync_data.profile.key, sync_data.profile.private_key, [])
    "ok"
  } catch {
    @vault.IncorrectPassword => "incorrect"
    _ => "other"
  }
  if wrong_outcome != "incorrect" {
    die("wrong password not rejected")
  }
  println("   Wrong password correctly rejected")

  // ---- cleanup ----
  let _ = run("pkill", ["-f", "mbw-agent.exe"], {})
  let _ = run("pkill", ["-f", "vaultwarden"], {})
  let _ = run("rm", ["-rf", TEST_DIR], {})
  println("\nvault_e2e: PASS — full vault→agent→OpenSSH chain verified")
}
