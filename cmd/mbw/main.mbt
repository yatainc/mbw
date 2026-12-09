///| mbw — CLI client for the mbw-agent daemon.

///|

///| Subcommands:

///|   unlock        unlock the vault (sends UNLOCK to agent)

///|   lock          lock the vault

///|   status        show agent + vault status

///|   list          list SSH key fingerprints (alias: keys)

///|   get <name>    show item info

///|   password <n>  print the password

///|   username <n>  print the username

///|   note <n>      print the note

///|   totp <n>      print the TOTP code

///|   keys          list SSH key fingerprints

///|   sync          re-sync from server

///|   stop-agent    stop the daemon

///|   config        show current config

///|   preflight     verify setup

///|   version       show version

///|

///| Communication: length-prefixed frames over the control socket.

///|
/// Fallback: if the agent is not running, one-shot mode (CI/dev).
fn usage() -> Unit {
  println("mbw — Bitwarden headless SSH agent")
  println("")
  println("usage: mbw <command> [options]")
  println("")
  println("commands:")
  println("  login           authenticate to the server without unlocking")
  println("  unlock          unlock the vault")
  println("  lock            lock the vault")
  println(
    "  touchid enable   enable Touch ID unlock on this Mac (online registration)",
  )
  println(
    "  touchid disable  lock and delete this Mac's Touch ID registration and key",
  )
  println("  status          show agent and vault status")
  println("  list            list SSH key fingerprints (alias: keys)")

  println("  add <name> [user] [--folder F] [--uri U]...  add a login")
  println("  add --note <name> [--folder F]               add a secure note")
  println("  edit <name|URI|UUID> [user] [--folder F] [-i|--ignorecase]")
  println(
    "  remove (rm)     same selectors as edit; --yes skips trash confirmation",
  )
  println("  get <name>      show item details")
  println("  password <name> print the item's password")
  println("  username <name> print the item's username")
  println("  note <name>     print the item's note")
  println("  keys            list SSH key fingerprints")
  println("  sync            re-sync vault from server")
  println("  stop-agent      stop the mbw-agent daemon")
  println("  config show|set|unset  manage local settings")
  println("  preflight       verify setup (exit 0 = ready)")
  println("  version         show version")
  println("")
  println("unlock uses MBW_PASSWORD, Touch ID, or a hidden terminal prompt")
  println("agent socket: ~/.config/mbw/control.sock")
}

///|
fn version() -> Unit {
  println("mbw 0.1.0 (pre-alpha)")
}

///|
fn fail_with(msg : String) -> Int32 {
  println("error: \{msg}")
  1
}

///|
/// Default paths.
fn control_socket_path() -> String {
  let home = match @env.get_env_var("HOME") {
    Some(h) => h
    None => "."
  }
  @config.default_control_socket_path(home)
}

///|
fn config_path() -> String {
  let home = match @env.get_env_var("HOME") {
    Some(h) => h
    None => "."
  }
  home + "/.config/mbw/config.json"
}

///| Send a single control command to the agent and read the response.

///|
/// Returns None if the agent is not running.
async fn send_control(command : String) -> String? {
  let path = control_socket_path()
  let stream = @uds.uds_connect(path) catch { _ => return None }
  defer stream.close()
  let body = @utf8.encode(command)
  let header = "\{body.length()}\n"
  stream.write(@utf8.encode(header)) catch {
    _ => return None
  }
  stream.write(body) catch {
    _ => return None
  }
  guard (stream.read_until(b"\n") catch { _ => None }) is Some(hdr) &&
    hdr.length() <= 8 else {
    return None
  }
  let len = @string.parse_int(@utf8.decode(hdr).trim()) catch {
    _ => return None
  }
  if len < 0 || len > 1048576 {
    return None
  }
  let body = stream.read_exactly(len) catch { _ => return None }
  let response = @utf8.decode(body) catch { _ => return None }
  Some(response)
}

///| Send a control command; if the agent is not running, return None

///|
/// and the caller falls back to one-shot mode.

///|
/// Check if the agent is running.
async fn agent_running() -> Bool {
  let r = send_control("PING")
  r is Some("pong")
}

///|
/// Load config for one-shot mode.
async fn load_config() -> @config.Config? {
  let path = config_path()
  let content = @fs.read_text(path) catch {
    _ => {
      println("error: cannot read config \{path}")
      return None
    }
  }
  let j = @json.parse(content) catch {
    _ => {
      println("error: invalid JSON in \{path}")
      return None
    }
  }
  Some(@config.parse_config(j)) catch {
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

///| Send a control command, print the response, and compute the exit

///| code (0 on success, 1 on ERROR / agent down). When `ok_msg` is given

///| and the response is not an error, prints `ok_msg` instead of the raw

///|
/// response (LOCK -> "locked", SYNC -> "synced", ...).
async fn control_command(command : String, ok_msg? : String) -> Int32 {
  match send_control(command) {
    Some(r) => {
      if r.has_prefix("ERROR") {
        println(r)
        return 1
      }
      if ok_msg is Some(msg) {
        if r == "ok" {
          println(msg)
        } else if r.split_once("\n") is Some(("ok", warnings)) {
          println("\{msg}\n\{warnings}")
        } else {
          return fail_with("unexpected agent response")
        }
      } else {
        println(r)
      }
      0
    }
    None => fail_with("agent not running")
  }
}

///|
/// The CLI entry point.
async fn main {
  let exit_code = cli_main()
  if exit_code != 0 {
    @env.exit(exit_code)
  }
}

///|
extern "C" fn has_terminal() -> Bool = "mbw_has_terminal"

///|
#borrow(buffer)
extern "C" fn read_password(buffer : FixedArray[Byte], length : Int32) -> Int32 = "mbw_read_password"

///|
async fn password_command(verb : String, success : String) -> Int32 {
  let password = match @env.get_env_var("MBW_PASSWORD") {
    Some(value) => value
    None => {
      if !has_terminal() {
        return fail_with(
          "MBW_PASSWORD is not set and no interactive terminal is available",
        )
      }
      let buffer = FixedArray::make(4096, b'\x00')
      let length = read_password(buffer, buffer.length())
      defer (for i in 0..<buffer.length() {
        buffer[i] = b'\x00'
      })
      if length < 0 {
        return fail_with("password input cancelled or unreadable")
      }
      @utf8.decode(Bytes::from_array(buffer[:length])) catch {
        _ => return fail_with("password is not valid UTF-8")
      }
    }
  }
  if password.is_empty() {
    return fail_with("password is empty")
  }
  if !ensure_agent() {
    return fail_with("agent not running and auto-spawn failed")
  }
  control_command("\{verb} \{password}", ok_msg=success)
}

///|
async fn unlock() -> Int32 {
  if @env.get_env_var("MBW_PASSWORD") is None && has_terminal() {
    if !ensure_agent() {
      return fail_with("agent not running and auto-spawn failed")
    }
    match send_control("TOUCHID_AVAILABLE") {
      Some("yes") => return control_command("TOUCHID_UNLOCK", ok_msg="unlocked")
      Some("no") => ()
      _ => return fail_with("could not determine Touch ID availability")
    }
  }
  password_command("UNLOCK", "unlocked")
}

///|
async fn cli_main() -> Int32 {
  let all_args = @env.args()
  let args : Array[String] = []
  for i = 1; i < all_args.length(); i = i + 1 {
    args.push(all_args[i])
  }
  if args.length() < 1 {
    usage()
    return 0
  }
  let cmd = args[0]
  match cmd {
    "version" | "--version" | "-v" => {
      version()
      0
    }
    "help" | "--help" | "-h" => {
      usage()
      0
    }
    "login" =>
      if args.length() == 1 {
        password_command("LOGIN", "logged in")
      } else {
        fail_with("usage: mbw login")
      }
    "unlock" =>
      if args.length() == 1 {
        unlock()
      } else {
        fail_with("usage: mbw unlock")
      }
    "lock" =>
      if args.length() == 1 {
        control_command("LOCK", ok_msg="locked")
      } else {
        fail_with("usage: mbw lock")
      }
    "touchid" =>
      match args {
        ["touchid", "enable"] => password_command("TOUCHID_SETUP", "unlocked")
        ["touchid", "disable"] => {
          if !ensure_agent() {
            return fail_with("agent not running and auto-spawn failed")
          }
          control_command("TOUCHID_REMOVE", ok_msg="locked")
        }
        _ => fail_with("usage: mbw touchid enable|disable")
      }
    "status" =>
      match send_control("STATUS") {
        Some(r) => {
          println("\{r}")
          0
        }
        None => {
          println("agent: not running")
          1
        }
      }
    // R6-7: exit 1 on error (consistent with other secret commands)
    "list" | "keys" => control_command("LIST")
    "get" => {
      if args.length() < 2 {
        println("usage: mbw get <name>")
        return 1
      }
      // P0-2 (H-1/M-12): exit 1 on error
      control_command("GET \{args[1]}")
    }
    "password" | "username" | "note" | "totp" => {
      if args.length() < 2 {
        println("usage: mbw \{cmd} <name>")
        return 1
      }
      // P0-2 (H-1/M-12): exit 1 on error (locked, not found, denied)
      control_command("\{cmd.to_upper()} \{args[1]}")
    }
    "add" | "edit" | "remove" | "rm" => write_command(args)
    "sync" => control_command("SYNC", ok_msg="synced")
    "stop-agent" => control_command("STOP", ok_msg="agent stopped")
    "config" => config_command(args)
    "preflight" => {
      let running = agent_running()
      let cfg = load_config()
      println("agent: \{if running { "running" } else { "not running" }}")
      println("config: \{if cfg is Some(_) { "ok" } else { "error" }}")
      if running {
        match send_control("STATUS") {
          Some(st) => println("vault: \{st}")
          None => println("vault: unknown")
        }
      }
      if cfg is Some(_) {
        println("status: ready — try: mbw unlock")
        0
      } else {
        1
      }
    }
    _ => {
      println("unknown command: \{cmd}")
      usage()
      1
    }
  }
}

///| Auto-spawn mbw-agent if not running (rbw-style UX).

///|
/// Returns true if the agent is (now) running.
async fn ensure_agent() -> Bool {
  if agent_running() {
    return true
  }
  // Only the fixed install path or an explicit absolute developer override.
  let path = @env.get_env_var("MBW_AGENT").unwrap_or("/usr/local/bin/mbw-agent")
  guard path.has_prefix("/") && @fs.exists(path) else { return false }
  // Do not retain the CLI's MBW_PASSWORD in the long-lived daemon environment.
  let env : Map[String, String] = Map([])
  for
    key in [
      "HOME", "MBW_CA_FILE", "MBW_SE_HELPER", "SSL_CERT_FILE", "SSL_CERT_DIR",
    ] {
    if @env.get_env_var(key) is Some(value) {
      env.set(key, value)
    }
  }
  let _agent = @process.spawn_orphan(
    path,
    [],
    extra_env=env,
    inherit_env=false,
    stdin=@process.Empty,
    stdout=@process.Discard,
    stderr=@process.Discard,
  ) catch {
    _ => return false
  }
  // Wait for the agent to come up
  for i = 0; i < 30; i = i + 1 {
    if agent_running() {
      return true
    }
    @async.sleep(100)
  }
  false
}
