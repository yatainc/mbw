///| mbw-agent — the mbw daemon.

///| Serves:

///|   1. SSH agent protocol (SSH_AUTH_SOCK) — signing, key listing

///|   2. Control protocol (line-based) — unlock, lock, status, secrets

///|

///| Usage:

///|   mbw-agent [--config <path>]

///|     [--ssh-socket <path>] [--control-socket <path>]

///|

///| Starts locked. The CLI sends UNLOCK <password> over the control

///| socket; the agent then does prelogin→KDF→login→sync→vault-unlock,

///| loads SSH keys into memory, and serves signing requests.

///|
/// Lock timeout auto-locks. STOP exits.
fn usage() -> Unit {
  println(
    "usage: mbw-agent [--config <path>] [--ssh-socket <path>] [--control-socket <path>]",
  )
}

///|
fn be_u32(b : Bytes) -> Int32 {
  // L-R3-10: Byte.to_uint() returns 0..255, masks are redundant
  ((b[0].to_uint() << 24) |
  (b[1].to_uint() << 16) |
  (b[2].to_uint() << 8) |
  b[3].to_uint()).reinterpret_as_int()
}

///|
/// Read one request frame from the stream: u32 length + body.
async fn read_frame(stream : @raw_fd.RawFdStream) -> Bytes? {
  let header = stream.read_exactly(4) catch { _ => return None }
  let len = be_u32(header)
  if len < 1 || len > 262144 {
    return None // protocol violation: drop the connection
  }
  let body = stream.read_exactly(len) catch { _ => return None }
  Some(body)
}

///|

///|
async fn serve_ssh_connection(
  rt : @daemon.AgentRuntime,
  fd : @types.Fd,
) -> Unit {
  let stream = @raw_fd.RawFdStream::RawFdStream(fd) catch { _ => return }
  defer stream.close()
  while true {
    let body = match read_frame(stream) {
      Some(b) => b
      None => return
    }
    let frame = @msg.encode_response(@daemon.handle_agent_request(rt, body))
    stream.write(frame) catch {
      _ => return
    }
  }
}

///|
/// Serve one control connection: line-based commands.
async fn serve_control_connection(
  rt : @daemon.AgentRuntime,
  fd : @types.Fd,
) -> Unit {
  let stream = @raw_fd.RawFdStream::RawFdStream(fd) catch { _ => return }
  defer stream.close()
  while rt.running {
    // M-R3-8: length-prefixed request (same as response side)
    let line = match read_request(stream) {
      Some(s) => s
      None => return
    }
    let response = @daemon.handle_agent_control(rt, line)
    // H-7 fix: length-prefixed response (empty lines in NOTE/GET
    // content no longer truncate the response at the first \n\n)
    let body = @utf8.encode(response)
    let header = "\{body.length()}\n"
    stream.write(@utf8.encode(header)) catch {
      _ => return
    }
    stream.write(body) catch {
      _ => return
    }
  }
}

///|
/// Parse command-line arguments.
fn parse_args(args : Array[String]) -> (String?, String?, String?) {
  let mut config : String? = None
  let mut ssh_socket : String? = None
  let mut control_socket : String? = None
  let mut i = 0
  while i < args.length() {
    let has_value = i + 1 < args.length()
    let value : String = if has_value { args[i + 1] } else { "" }
    match args[i] {
      "--config" =>
        if has_value {
          config = Some(value)
          i = i + 1
        }
      "--ssh-socket" =>
        if has_value {
          ssh_socket = Some(value)
          i = i + 1
        }
      "--control-socket" =>
        if has_value {
          control_socket = Some(value)
          i = i + 1
        }
      // L-R3-17: fail-fast on unknown arguments (prevents silent
      // misconfiguration — the e2e flag rename went unnoticed for
      // this exact reason)
      _ => {
        println("error: unknown argument: \{args[i]}")
        usage()
        @env.exit(2)
      }
    }
    i = i + 1
  }
  (config, ssh_socket, control_socket)
}

///|
/// Load config from the given path or the default.
async fn load_config_or_default(path : String?) -> @config.Config? {
  let config_path = match path {
    Some(p) => p
    None => {
      let home = match @env.get_env_var("HOME") {
        Some(h) => h
        None => "."
      }
      home + "/.config/mbw/config.json"
    }
  }
  let content = @fs.read_text(config_path) catch {
    _ => {
      println("error: cannot read config \{config_path}")
      return None
    }
  }
  let j = @json.parse(content) catch {
    _ => {
      println("error: invalid JSON in \{config_path}")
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
/// Main entry point.
async fn main {
  let all_args = @env.args()
  let args : Array[String] = []
  for i = 1; i < all_args.length(); i = i + 1 {
    args.push(all_args[i])
  }
  if args.length() >= 1 && (args[0] == "--help" || args[0] == "-h") {
    usage()
    return
  }
  // No args: run with defaults (daemon mode)

  let (config_arg, ssh_socket_arg, control_socket_arg) = parse_args(args)

  // Load config
  let cfg = match load_config_or_default(config_arg) {
    Some(c) => c
    None => return
  }

  // Determine socket paths
  let home = match @env.get_env_var("HOME") {
    Some(h) => h
    None => "."
  }
  let ssh_socket = match ssh_socket_arg {
    Some(p) => p
    None => @config.default_ssh_socket_path(home)
  }
  let control_socket = match control_socket_arg {
    Some(p) => p
    None => @config.default_control_socket_path(home)
  }

  // Create the runtime
  let rt = @daemon.AgentRuntime::new(cfg)

  println("mbw-agent: locked (vault keys not loaded)")
  println("ssh socket: \{ssh_socket}")
  println("control: \{control_socket}")

  // Listen on SSH socket
  let ssh_server : @uds.UdsServer = @uds.UdsServer::listen(ssh_socket) catch {
    @uds.OsError(n) => {
      println("error: ssh socket listen failed (errno \{n})")
      return
    }
    @uds.BadPath => {
      println("error: bad ssh socket path")
      return
    }
  }

  // Listen on control socket
  let control_server : @uds.UdsServer = @uds.UdsServer::listen(control_socket) catch {
    @uds.OsError(n) => {
      println("error: control socket listen failed (errno \{n})")
      ssh_server.close()
      return
    }
    @uds.BadPath => {
      println("error: bad control socket path")
      ssh_server.close()
      return
    }
  }

  // TODO (M-5): move default rules into config with per-item policy.
  for operation in ["list", "sign", "read", "totp"] {
    rt.policy.allow("*", operation)
  }

  // Main loop: serve both sockets + timeout checker
  let interval : Int32 = cfg.accept_interval_ms

  // Shared flag for the loop

  // L-R3-11: no intermediate Bool + ignore
  try
    @async.with_task_group() <| group => {
      // Task 1: SSH agent socket
      group.spawn_bg(no_wait=true, allow_failure=true) <| () => {
        while rt.running {
          match ssh_server.try_accept() {
            Some(conn) =>
              group.spawn_bg(no_wait=true, allow_failure=true) <| () => {
                serve_ssh_connection(rt, conn)
              }
            None => @async.sleep(interval)
          }
        }
      }

      // Task 2: control socket
      group.spawn_bg(no_wait=true, allow_failure=true) <| () => {
        while rt.running {
          match control_server.try_accept() {
            Some(conn) =>
              group.spawn_bg(no_wait=true, allow_failure=true) <| () => {
                serve_control_connection(rt, conn)
              }
            None => @async.sleep(interval)
          }
        }
      }

      // Main: timeout checker (H-3: single place that clears secrets)
      while rt.running {
        @async.sleep(1000)
        @daemon.AgentRuntime::check_timeout(rt)
      }
    }
  catch {
    _ => ()
  }

  // Cleanup
  ssh_server.close()
  control_server.close()
  @uds.uds_remove(ssh_socket)
  @uds.uds_remove(control_socket)
  println("mbw-agent: stopped")
}

///| M-R3-8: Read a length-prefixed request from the stream.

///|
/// Format: <decimal_length>\n<command_bytes>
async fn read_request(stream : @raw_fd.RawFdStream) -> String? {
  let header : Bytes? = stream.read_until(b"\n") catch { _ => None }
  let hdr = match header {
    Some(h) => h
    None => return None
  }
  let hdr_str = @utf8.decode(hdr) catch { _ => return None }
  let hb = @utf8.encode(hdr_str.trim())
  if hb.length() == 0 || hb.length() > 7 {
    return None
  }
  let mut len = 0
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
  let s : String? = Some(@utf8.decode(body)) catch { _ => None }
  s
}
