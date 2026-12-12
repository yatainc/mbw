///|
/// mbw — CLI client for the mbw-agent daemon.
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
    "  touchid enable   enable local vault + session unlock with Touch ID or Mac password (online registration)",
  )
  println(
    "  touchid disable  lock and forget this Mac's saved vault and session enrollment",
  )
  println("  status          show agent and vault status")
  println(
    "  item list [--title TITLE] [--username U] [--folder F] [--category C] [-i]",
  )
  println("  item get SELECTOR [--username U] [--folder F] [--category C] [-i]")
  println(
    "           [--fields username|public-key|password|note | --otp] [--reveal]",
  )
  println(
    "    List/get return metadata JSON by default. Password and note require --reveal.",
  )
  println(
    "  item create --category login|note|ssh-key --title TITLE [--folder F]",
  )
  println(
    "    Login: [--username U] [--uri URI]...; note: hidden prompt or redirected stdin.",
  )
  println(
    "  item edit SELECTOR [--username U] [--folder F] [-i] [--note TEXT|-]",
  )
  println("    --note - reads redirected stdin (UTF-8, max 65536 bytes).")
  println(
    "    --note TEXT exposes the note in shell history and process listings.",
  )
  println("  item delete SELECTOR [--username U] [--folder F] [-i] [--yes]")
  println(
    "    SELECTOR is a name, URI or UUID; -i ignores case; --yes skips trash confirmation.",
  )
  println("  sync            re-sync vault from server")
  println("  stop-agent      stop the mbw-agent daemon")
  println("  config show|set|unset  manage local settings")
  println("  preflight       verify setup (exit 0 = ready)")
  println("  version         show version")
  println("")
  println(
    "unlock uses MBW_PASSWORD, macOS authentication, or a hidden master-password prompt",
  )
  println(
    "If login, password unlock, or touchid enable requires an authenticator code,",
  )
  println(
    "enter six digits at the hidden terminal prompt. No stdin, flag, or environment option.",
  )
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
/// A connection error means nothing was sent. After connecting, a missing
/// reply cannot tell us whether a mutation took effect.
async fn exchange_control(
  command : String,
  path~ : String = @config.default_control_socket_path(
    @env.get_env_var("HOME").unwrap_or("."),
  ),
) -> String? raise @uds.UdsError {
  let stream = @uds.uds_connect(path)
  defer stream.close()
  try {
    let body = @utf8.encode(command)
    stream.write(@utf8.encode("\{body.length()}\n"))
    stream.write(body)
    guard stream.read_until(b"\n") is Some(hdr) && hdr.length() <= 8 else {
      return None
    }
    let len = @string.parse_int(@utf8.decode(hdr).trim())
    guard len >= 0 && len <= 1048576 else { return None }
    Some(@utf8.decode(stream.read_exactly(len)))
  } catch {
    _ => None
  }
}

///|
async fn send_control(command : String) -> String? {
  exchange_control(command) catch {
    _ => None
  }
}

///|
/// Check if the agent is running.
async fn agent_running() -> Bool {
  send_control("PING") == Some("pong")
}

///|
async fn control_command(command : String, ok_msg~ : String) -> Int32 {
  report_control(send_control(command), ok_msg~)
}

///|
fn report_control(response : String?, ok_msg~ : String) -> Int32 {
  match response {
    None => return fail_with("agent not running")
    Some("ok") => println(ok_msg)
    Some(r) if r.has_prefix("ERROR") => {
      println(r)
      return 1
    }
    Some(r) => {
      guard r.strip_prefix("ok\n") is Some(warnings) else {
        return fail_with("unexpected agent response")
      }
      println("\{ok_msg}\n\{warnings}")
    }
  }
  0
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
  let response = send_control("\{verb} \{password}")
  guard response is Some("TOTP_REQUIRED") else {
    return report_control(response, ok_msg=success)
  }
  if !has_terminal() {
    return fail_with("authenticator code requires an interactive terminal")
  }
  let code = hidden("Authenticator code: ") catch {
    _ => return fail_with("authenticator code cancelled or unreadable")
  }
  guard totp_command(verb, password, code) is Some(command) else {
    return fail_with("authenticator code must be six ASCII digits")
  }
  control_command(command, ok_msg=success)
}

///|
fn totp_command(verb : String, password : String, code : String) -> String? {
  guard code.length() == 6 && code.iter().all(c => c.is_ascii_digit()) else {
    return None
  }
  let payload : Json = {
    "password": Json::string(password),
    "code": Json::string(code),
  }
  Some("\{verb}_TOTP " + payload.stringify())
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
      Some(r) if r.strip_prefix("ERROR ") is Some(reason) =>
        return fail_with(reason.to_owned())
      _ => return fail_with("could not determine Touch ID availability")
    }
  }
  password_command("UNLOCK", "unlocked")
}

///|
async fn cli_main() -> Int32 {
  let args = @env.args()[1:].to_owned()
  if args.is_empty() {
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
    "login"
    | "unlock"
    | "lock"
    | "status"
    | "sync"
    | "stop-agent"
    | "preflight" if args.length() != 1 => fail_with("usage: mbw \{cmd}")
    "login" => password_command("LOGIN", "logged in")
    "unlock" => unlock()
    "lock" => control_command("LOCK", ok_msg="locked")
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
    "item" =>
      match args.get(1) {
        Some("list" | "get") => read_command(args)
        Some("create" | "edit" | "delete") => write_command(args)
        _ => fail_with("usage: mbw item list|get|create|edit|delete")
      }
    "sync" => control_command("SYNC", ok_msg="synced")
    "stop-agent" => control_command("STOP", ok_msg="agent stopped")
    "config" => config_command(args)
    "preflight" => {
      let status = send_control("STATUS")
      let cfg = @config.load(@config.default_config_path())
      if cfg is Err(reason) {
        println("error: \{reason}")
      }
      println(
        "agent: \{if status is Some(_) { "running" } else { "not running" }}",
      )
      println("config: \{if cfg is Ok(_) { "ok" } else { "error" }}")
      if status is Some(st) {
        println("vault: \{st}")
      }
      guard cfg is Ok(_) else { return 1 }
      println("status: ready — try: mbw unlock")
      0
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
  for _ in 0..<30 {
    if agent_running() {
      return true
    }
    @async.sleep(100)
  }
  false
}
