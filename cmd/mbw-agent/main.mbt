///| mbw-agent — the mbw daemon.

///| Serves:

///|   1. SSH agent protocol (SSH_AUTH_SOCK) — signing, key listing

///|   2. Control protocol (line-based) — unlock, lock, status, secrets

///|

///| Usage:

///|   mbw-agent [--config <path>]

///|     [--ssh-socket <path>] [--control-socket <path>]

///|     [--key <openssh-file>]...   (dev: load keys without a vault)

///|

///| Starts locked. The CLI sends UNLOCK <password> over the control

///| socket; the agent then does prelogin→KDF→login→sync→vault-unlock,

///| loads SSH keys into memory, and serves signing requests.

///|
/// Lock timeout auto-locks. STOP exits.
fn usage() -> Unit {
  println(
    "usage: mbw-agent [--config <path>] [--ssh-socket <path>] [--control-socket <path>] [--key <file>]...",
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
/// Read one line from the stream (for control protocol).
async fn read_line(stream : @raw_fd.RawFdStream) -> String? {
  let body : Bytes? = stream.read_until(b"\n") catch { _ => None }
  let b = match body {
    Some(bytes) => bytes
    None => return None
  }
  if b.length() > 65536 {
    return None
  }
  let mut end = b.length()
  while end > 0 && (b[end - 1] == b'\n' || b[end - 1] == b'\r') {
    end = end - 1
  }
  let s : String = @utf8.decode(b[0:end]) catch { _ => return None }
  Some(s)
}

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
    // Check lock state per request (lock takes effect on live connections)
    if rt.daemon.locked {
      let response = @msg.AgentResponse::Failure
      let frame = @msg.encode_response(response)
      stream.write(frame) catch {
        _ => return
      }
      continue
    }
    // Dispatch: sealed keys path (vault mode) or plaintext path (dev mode)
    // M-10/H-8: vault mode goes through daemon's handle_agent_request
    // (policy check + audit + sealed key unseal all in one place)
    let response : @msg.AgentResponse = if rt.dev_mode {
      // Dev mode: plaintext keys from --key files (no vault)
      // M-R3-5: dev mode also goes through policy/audit
      @agent.handle_request_with_policy(
        rt.store,
        rt.daemon.policy,
        rt.daemon.audit,
        body,
      )
    } else {
      // Vault mode: sealed SSH keys (policy + audit + in-memory encryption)
      @daemon.handle_agent_request(rt, body)
    }
    let frame = @msg.encode_response(response)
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
fn parse_args(
  args : Array[String],
) -> (String?, String?, String?, Array[String]) {
  let mut config : String? = None
  let mut ssh_socket : String? = None
  let mut control_socket : String? = None
  let keys : Array[String] = []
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
      "--key" =>
        if has_value {
          keys.push(value)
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
  (config, ssh_socket, control_socket, keys)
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
/// Load dev-mode keys (OpenSSH files) into the agent store.
async fn load_dev_keys(
  rt : @daemon.AgentRuntime,
  key_files : Array[String],
) -> Bool {
  for file in key_files {
    let text = @fs.read_text(file) catch {
      _ => {
        println("error: cannot read key file \{file}")
        return false
      }
    }
    // Prefer the key's own embedded comment; fall back to the filename
    let effective : String = try {
      let (_, embedded) = @keys.parse_openssh_private_with_comment(text)
      if embedded.length() > 0 {
        embedded
      } else {
        file
      }
    } catch {
      _ => file
    }
    rt.store.add_openssh(text, effective) catch {
      _ => {
        println("error: bad key \{file}")
        return false
      }
    }
  }
  true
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

  let (config_arg, ssh_socket_arg, control_socket_arg, key_files) = parse_args(
    args,
  )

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

  // Dev mode: load keys from files (skip vault)
  if key_files.length() > 0 {
    if !load_dev_keys(rt, key_files) {
      return
    }
    // Dev mode: treat as unlocked (no vault, but keys loaded)
    // H-R3-1 fix: use unlock_dev to set unlocked_at (prevents auto-lock
    // after ~1 second from the timeout checker)
    rt.dev_mode = true
    rt.daemon.unlock_dev()
    println(
      "mbw-agent: \{rt.store.entries.length()} dev key(s) on \{ssh_socket}",
    )
  } else {
    println("mbw-agent: locked (vault keys not loaded)")
  }
  println("ssh socket: \{ssh_socket}")
  println("control: \{control_socket}")

  // Listen on SSH socket
  @uds.uds_remove(ssh_socket)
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
  @uds.uds_remove(control_socket)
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

  // Policy for SSH signing
  // H-8: policy lives on rt.daemon (single source of truth)
  // H-1 fix: allow read/totp for all items (matching current UX).
  // TODO (M-5): move to config file with per-item policy.
  rt.daemon.policy.allow("*", "list")
  rt.daemon.policy.allow("*", "sign")
  rt.daemon.policy.allow("*", "read")
  rt.daemon.policy.allow("*", "totp")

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
