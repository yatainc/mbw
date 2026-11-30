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
  println("  list            list SSH key fingerprints (alias: keys)")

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
  // M-R3-8: length-prefixed request (supports passwords/names
  // containing newlines)
  let body = @utf8.encode(command)
  let header = "\{body.length()}\n"
  stream.write(@utf8.encode(header)) catch {
    _ => return None
  }
  stream.write(body) catch {
    _ => return None
  }
  // H-7 fix: length-prefixed response (reads exactly N bytes, no
  // truncation at internal blank lines in NOTE/GET content)
  let header : Bytes? = stream.read_until(b"\n") catch { _ => None }
  let hdr = match header {
    Some(h) => h
    None => return None
  }
  let hdr_str = @utf8.decode(hdr) catch { _ => return None }
  // manual int parse (avoid strconv dependency)
  let mut len = 0
  let hb = @utf8.encode(hdr_str.trim())
  if hb.length() == 0 || hb.length() > 7 {
    return None
  }
  for i = 0; i < hb.length(); i = i + 1 {
    if hb[i] < b'0' || hb[i] > b'9' {
      return None
    }
    len = len * 10 + (hb[i] - b'0').to_int()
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

///|
/// The CLI entry point.
async fn main {
  let exit_code = cli_main()
  if exit_code != 0 {
    @env.exit(exit_code)
  }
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
    "unlock" => {
      let password = match @env.get_env_var("MBW_PASSWORD") {
        Some(p) => p
        None => return fail_with("MBW_PASSWORD not set")
      }
      // Auto-spawn the agent if not running
      if !agent_running() {
        if !ensure_agent() {
          return fail_with("agent not running and auto-spawn failed")
        }
      }
      match send_control("UNLOCK \{password}") {
        // H-R3-4: "ok\nwarning: ..." also means success (SSH key
        // decryption warnings don't make the unlock fail)
        Some(r) =>
          if r.has_prefix("ok") {
            println("unlocked")
            // print any warning lines to stderr
            let lines = r.split("\n")
            let mut first = true
            for line in lines {
              if first {
                first = false
              } else {
                println("warning: \{line}")
              }
            }
            0
          } else {
            println("\{r}")
            1
          }
        None => return fail_with("agent not running — start with: mbw-agent")
      }
    }
    "lock" =>
      match send_control("LOCK") {
        Some("ok") => {
          println("locked")
          0
        }
        Some(r) => {
          println("\{r}")
          1
        }
        None => return fail_with("agent not running")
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
    "list" | "keys" =>
      match send_control("LIST") {
        Some(r) => {
          println("\{r}")
          // R6-7: exit 1 on error (consistent with other secret commands)
          if r.has_prefix("ERROR") {
            1
          } else {
            0
          }
        }
        None => return fail_with("agent not running")
      }
    "get" => {
      if args.length() < 2 {
        println("usage: mbw get <name>")
        return 1
      }
      match send_control("GET \{args[1]}") {
        Some(r) => {
          println("\{r}")
          // P0-2 (H-1/M-12): exit 1 on error
          if r.has_prefix("ERROR") {
            1
          } else {
            0
          }
        }
        None => return fail_with("agent not running")
      }
    }
    "password" | "username" | "note" | "totp" => {
      if args.length() < 2 {
        println("usage: mbw \{cmd} <name>")
        return 1
      }
      match send_control("\{cmd.to_upper()} \{args[1]}") {
        Some(r) => {
          println("\{r}")
          // P0-2 (H-1/M-12): exit 1 on error (locked, not found, denied)
          if r.has_prefix("ERROR") {
            1
          } else {
            0
          }
        }
        None => return fail_with("agent not running")
      }
    }
    "sync" =>
      match send_control("SYNC") {
        Some("ok") => {
          println("synced")
          0
        }
        Some(r) => {
          println("\{r}")
          1
        }
        None => return fail_with("agent not running")
      }
    "stop-agent" =>
      match send_control("STOP") {
        Some("ok") => {
          println("agent stopped")
          0
        }
        Some(r) => {
          println("\{r}")
          1
        }
        None => return fail_with("agent not running")
      }
    "config" =>
      match load_config() {
        Some(c) => {
          println("base_url: \{c.base_url}")
          println("email: \{c.email}")
          println("socket: \{c.socket_path}")
          println("lock_timeout: \{c.lock_timeout}s")
          0
        }
        None => 1
      }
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
  // Find the agent binary
  let agent_path : String? = match @env.get_env_var("MBW_AGENT") {
    Some(p) => if @fs.exists(p) { Some(p) } else { None }
    None => {
      // Look in common locations
      let home = match @env.get_env_var("HOME") {
        Some(h) => h
        None => "."
      }
      let candidates : Array[String] = [
        // P0-1 (High-3/C-1): user-writable bin path REMOVED
        // allows master password theft via trojan agent.
        // Only MBW_AGENT env or admin-owned paths are allowed.
        "/usr/local/bin/mbw-agent",
      ]
      // H-R3-5: CWD-relative paths removed (arbitrary binary execution
      // from a malicious checkout). Dev builds require MBW_AGENT env.
      // MBW_AGENT takes precedence above.
      let mut found : String? = None
      for c in candidates {
        if @fs.exists(c) {
          found = Some(c)
          break
        }
      }
      found
    }
  }
  let path = match agent_path {
    Some(p) => p
    None => return false
  }
  // spawn the agent
  // Spawn the agent (detached, orphan)
  let _agent = @process.spawn_orphan(
    path,
    [],
    // M-R3-7: Discard instead of Collect (no one reads the pipes;
    // Collect would block the agent if it writes >64KB to stderr)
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
