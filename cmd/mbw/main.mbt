///| mbw — CLI client for the mbw-agent daemon.

///|

///| Subcommands:

///|   unlock        unlock the vault (sends UNLOCK to agent)

///|   lock          lock the vault

///|   status        show agent + vault status

///|   list          list vault items

///|   search        search items by name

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

///| Communication: control socket (UDS, line-based).

///|
/// Fallback: if the agent is not running, one-shot mode (CI/dev).
fn usage() -> Unit {
  println("mbw — Bitwarden headless SSH agent")
  println("")
  println("usage: mbw <command> [options]")
  println("")
  println("commands:")
  println("  unlock          unlock the vault (agent or one-shot)")
  println("  lock            lock the vault")
  println("  status          show agent and vault status")
  println("  list            list vault items")
  println("  search <term>   search items by name")
  println("  get <name>      show item details")
  println("  password <name> print the item's password")
  println("  username <name> print the item's username")
  println("  note <name>     print the item's note")
  println("  keys            list SSH key fingerprints")
  println("  sync            re-sync vault from server")
  println("  stop-agent      stop the mbw-agent daemon")
  println("  config          show current configuration")
  println("  preflight       verify setup (exit 0 = ready)")
  println("  version         show version")
  println("")
  println("password sources: MBW_PASSWORD env (one-shot mode)")
  println("agent socket: ~/.config/mbw/control.sock")
}

///|
fn version() -> Unit {
  println("mbw 0.1.0 (pre-alpha)")
}

///|
fn fail_with(msg : String) -> Unit {
  println("error: \{msg}")
}

///|
/// Default paths.
fn control_socket_path() -> String {
  let home = match @env.get_env_var("HOME") {
    Some(h) => h
    None => "."
  }
  home + "/.config/mbw/control.sock"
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
  // Send the command
  let msg = @utf8.encode(command + "\n")
  stream.write(msg) catch {
    _ => return None
  }
  // Read response until blank line (\n\n) or EOF
  let buf : Array[Byte] = []
  let mut response : String = ""
  let mut attempts = 0
  while attempts < 200 {
    let chunk = stream.read_exactly(1) catch { _ => break }
    buf.push(chunk[0])
    // Check for terminator: \n\n
    if buf.length() >= 2 &&
      buf[buf.length() - 1] == b'\n' &&
      buf[buf.length() - 2] == b'\n' {
      break
    }
    attempts = attempts + 1
  }
  // Decode the buffer
  let b = Bytes::from_array(buf)
  // Strip the trailing \n\n
  let len = b.length()
  let end = if len >= 2 { len - 2 } else { len }
  response = @utf8.decode(b[0:end]) catch { _ => "" }
  Some(response)
}

///| Send a control command; if the agent is not running, return None

///|
/// and the caller falls back to one-shot mode.
async fn agent_command(command : String) -> String? {
  send_control(command)
}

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

///|
/// The CLI entry point.
async fn main {
  let all_args = @env.args()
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
      // Get password from env
      let password = match @env.get_env_var("MBW_PASSWORD") {
        Some(p) => p
        None => {
          fail_with("MBW_PASSWORD not set")
          return
        }
      }
      // Try agent first
      let response = agent_command("UNLOCK \{password}")
      match response {
        Some("ok") => println("unlocked")
        Some(r) => println("unlock: \{r}")
        None =>
          // One-shot fallback (CI mode)
          fail_with("agent not running — start with: mbw-agent")
      }
    }
    "lock" => {
      let response = agent_command("LOCK")
      match response {
        Some("ok") => println("locked")
        Some(r) => println("lock: \{r}")
        None => fail_with("agent not running")
      }
    }
    "status" => {
      let response = agent_command("STATUS")
      match response {
        Some(r) => println("\{r}")
        None => println("agent: not running")
      }
    }
    "list" | "search" => {
      // For now, use GET on each item — needs agent support
      let response = agent_command("LIST")
      match response {
        Some(r) => println("\{r}")
        None => fail_with("agent not running")
      }
    }
    "keys" => {
      let response = agent_command("LIST")
      match response {
        Some(r) => println("\{r}")
        None => fail_with("agent not running")
      }
    }
    "get" => {
      if args.length() < 2 {
        println("usage: mbw get <name>")
        return
      }
      let response = agent_command("GET \{args[1]}")
      match response {
        Some(r) => println("\{r}")
        None => fail_with("agent not running")
      }
    }
    "password" | "username" | "note" | "totp" => {
      if args.length() < 2 {
        println("usage: mbw \{cmd} <name>")
        return
      }
      let name = args[1]
      let command = match cmd {
        "password" => "PASSWORD \{name}"
        "username" => "USERNAME \{name}"
        "note" => "NOTE \{name}"
        "totp" => "TOTP \{name}"
        _ => "STATUS"
      }
      let response = agent_command(command)
      match response {
        Some(r) => println("\{r}")
        None => fail_with("agent not running")
      }
    }
    "sync" => {
      let response = agent_command("SYNC")
      match response {
        Some("ok") => println("synced")
        Some(r) => println("sync: \{r}")
        None => fail_with("agent not running")
      }
    }
    "stop-agent" => {
      let response = agent_command("STOP")
      match response {
        Some("ok") => println("agent stopped")
        Some(r) => println("stop: \{r}")
        None => fail_with("agent not running")
      }
    }
    "config" => {
      let cfg = match load_config() {
        Some(c) => c
        None => return
      }
      println("base_url: \{cfg.base_url}")
      println("email: \{cfg.email}")
      println("socket: \{cfg.socket_path}")
      println("lock_timeout: \{cfg.lock_timeout}s")
    }
    "preflight" => {
      let running = agent_running()
      let cfg_ok = load_config() is Some(_)
      println("agent: \{if running { "running" } else { "not running" }}")
      println("config: \{if cfg_ok { "ok" } else { "error" }}")
      if running {
        let st = agent_command("STATUS")
        let st_str : String = match st {
          Some(v) => v
          None => "unknown"
        }
        println("vault: \{st_str}")
      }
      if cfg_ok {
        println("status: ready — try: mbw unlock")
      }
    }
    _ => {
      println("unknown command: \{cmd}")
      usage()
    }
  }
}
