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
  ((b[0].to_uint() << 24) |
  ((b[1].to_uint() << 16) & 0xFF0000U) |
  ((b[2].to_uint() << 8) & 0xFF00U) |
  (b[3].to_uint() & 0xFFU)).reinterpret_as_int()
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
/// Serve one SSH agent connection.

///| Sign with a sealed key: unseal → sign → discard (plaintext exists

///|
/// only in this function's scope — microsecond window).
fn sign_with_encrypted_key(
  rt : @daemon.AgentRuntime,
  key_blob : Bytes,
  data : Bytes,
  flags : UInt32,
) -> @msg.AgentResponse {
  let session = match rt.session {
    Some(s) => s
    None => return @msg.AgentResponse::Failure
  }
  for sk in rt.encrypted_keys {
    if sk.public.to_blob() == key_blob {
      // unseal (plaintext exists only here)
      let key = @daemon.unseal_key(session, sk) catch {
        _ => return @msg.AgentResponse::Failure
      }
      // sign
      let sig : Bytes = match key {
        @keys.Ed25519(seed, _a) =>
          @keys.sign_ed25519(seed, data) catch {
            _ => return @msg.AgentResponse::Failure
          }
        @keys.Rsa(n, e, d, _p, _q) =>
          @keys.sign_rsa(n, e, d, data, flags) catch {
            _ => return @msg.AgentResponse::Failure
          }
      }
      return @msg.AgentResponse::SignResponse(sig)
    }
  }
  @msg.AgentResponse::Failure
}

///|
/// Identities from sealed keys (public key + comment — not sensitive).
fn encrypted_identities(rt : @daemon.AgentRuntime) -> Array[(Bytes, String)] {
  let out : Array[(Bytes, String)] = []
  for sk in rt.encrypted_keys {
    out.push((sk.public.to_blob(), sk.comment))
  }
  out
}

///|
async fn serve_ssh_connection(
  rt : @daemon.AgentRuntime,
  policy : @policy.Policy,
  audit_log : @policy.AuditLog,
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
    let response : @msg.AgentResponse = if rt.encrypted_keys.length() > 0 {
      // Vault mode: sealed SSH keys (Phase D — encrypted in memory)
      let req : @msg.AgentRequest? = Some(@msg.parse_request(body)) catch {
        _ => None
      }
      match req {
        Some(@msg.RequestIdentities) =>
          @msg.AgentResponse::IdentitiesAnswer(encrypted_identities(rt))
        Some(@msg.SignRequest(key_blob, data, flags)) =>
          sign_with_encrypted_key(rt, key_blob, data, flags)
        _ => @msg.AgentResponse::Failure
      }
    } else {
      // Dev mode: plaintext keys from files (no vault)
      @agent.handle_request(rt.store, body)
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
    let line = match read_line(stream) {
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
    let arg = args[i]
    if arg == "--config" {
      if i + 1 < args.length() {
        config = Some(args[i + 1])
        i = i + 2
        continue
      }
    } else if arg == "--ssh-socket" {
      if i + 1 < args.length() {
        ssh_socket = Some(args[i + 1])
        i = i + 2
        continue
      }
    } else if arg == "--control-socket" {
      if i + 1 < args.length() {
        control_socket = Some(args[i + 1])
        i = i + 2
        continue
      }
    } else if arg == "--key" {
      if i + 1 < args.length() {
        keys.push(args[i + 1])
        i = i + 2
        continue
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
    rt.store.add_openssh(text, file) catch {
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
  if args.length() < 1 || args[0] == "--help" || args[0] == "-h" {
    if args.length() < 1 {
      // No args: run with defaults (daemon mode)
    } else {
      usage()
      return
    }
  } else if args[0] == "--help" || args[0] == "-h" {
    usage()
    return
  }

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
    None => home + "/.config/mbw/agent.sock"
  }
  let control_socket = match control_socket_arg {
    Some(p) => p
    None => home + "/.config/mbw/control.sock"
  }

  // Create the runtime
  let rt = @daemon.AgentRuntime::new(cfg)

  // Dev mode: load keys from files (skip vault)
  if key_files.length() > 0 {
    if !load_dev_keys(rt, key_files) {
      return
    }
    // Dev mode: treat as unlocked (no vault, but keys loaded)
    rt.daemon.locked = false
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
  let policy = @policy.Policy::new()
  policy.allow("*", "list")
  policy.allow("*", "sign")
  let audit_log = @policy.AuditLog::new()

  // Main loop: serve both sockets + timeout checker
  let interval : Int32 = cfg.accept_interval_ms

  // Shared flag for the loop

  // Task group: two serve loops run concurrently
  let result : Bool = try {
    @async.with_task_group() <| group => {
      // Task 1: SSH agent socket
      group.spawn_bg(no_wait=true, allow_failure=true) <| () => {
        while rt.running {
          match ssh_server.try_accept() {
            Some(conn) =>
              group.spawn_bg(no_wait=true, allow_failure=true) <| () => {
                serve_ssh_connection(rt, policy, audit_log, conn)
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
    true
  } catch {
    _ => false
  }
  ignore(result)

  // Cleanup
  ssh_server.close()
  control_server.close()
  @uds.uds_remove(ssh_socket)
  @uds.uds_remove(control_socket)
  println("mbw-agent: stopped")
}
