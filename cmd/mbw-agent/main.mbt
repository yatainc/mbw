///|
/// The agent starts locked. SSH and control clients share one runtime, not a wire format.
fn usage() -> Unit {
  println(
    "usage: mbw-agent [--config <path>] [--ssh-socket <path>] [--control-socket <path>]",
  )
}

///|
async fn serve_ssh_connection(
  rt : @daemon.AgentRuntime,
  stream : @raw_fd.RawFdStream,
) -> Unit {
  while rt.running {
    let len = @wire.Reader::of(stream.read_exactly(4)).read_u32()
    guard len > 0U && len <= 262144U else { return }
    let body = stream.read_exactly(len.reinterpret_as_int())
    stream.write(@msg.encode_response(@daemon.handle_agent_request(rt, body)))
  }
}

///|
async fn read_request(stream : @raw_fd.RawFdStream) -> String? {
  guard stream.read_until(b"\n") is Some(hdr) && hdr.length() <= 8 else {
    return None
  }
  let len = @string.parse_int(@utf8.decode(hdr).trim())
  guard len >= 1 && len <= 1048576 else { return None }
  Some(@utf8.decode(stream.read_exactly(len)))
}

///|
async fn serve_control_connection(
  rt : @daemon.AgentRuntime,
  stream : @raw_fd.RawFdStream,
  close_listeners : () -> Unit,
) -> Unit {
  while rt.running {
    guard read_request(stream) is Some(line) else { return }
    let response = @daemon.handle_agent_control(rt, line)
    // Release both names before acknowledging STOP. This connection stays open.
    if !rt.running {
      close_listeners()
    }
    let body = @utf8.encode(response)
    stream.write(@utf8.encode("\{body.length()}\n"))
    stream.write(body)
  }
}

///|
fn parse_args(args : ArrayView[String]) -> (String?, String?, String?) {
  let mut config = None
  let mut ssh_socket = None
  let mut control_socket = None
  for i = 0; i < args.length(); i = i + 2 {
    guard args.get(i + 1) is Some(value) &&
      !value.is_empty() &&
      !value.has_prefix("--") else {
      usage()
      @env.exit(2)
    }
    match args[i] {
      "--config" => config = Some(value)
      "--ssh-socket" => ssh_socket = Some(value)
      "--control-socket" => control_socket = Some(value)
      _ => {
        usage()
        @env.exit(2)
      }
    }
  }
  (config, ssh_socket, control_socket)
}

///|
fn listen(kind : String, path : String) -> @uds.UdsServer? {
  Some(@uds.UdsServer::listen(path)) catch {
    @uds.OsError(n) => {
      println("error: \{kind} socket listen failed (errno \{n})")
      None
    }
    @uds.BadPath => {
      println("error: bad \{kind} socket path")
      None
    }
  }
}

///|
async fn main {
  let args = @env.args()[1:]
  if args is ["--help" | "-h", ..] {
    usage()
    return
  }
  let (config_arg, ssh_arg, control_arg) = parse_args(args)
  let cfg = match
    @config.load(config_arg.unwrap_or(@config.default_config_path())) {
    Ok(cfg) => cfg
    Err(reason) => {
      println("error: \{reason}")
      @env.exit(1)
    }
  }
  let home = @env.get_env_var("HOME").unwrap_or(".")
  let ssh_socket = match ssh_arg {
    Some(p) => p
    None if !cfg.socket_path.is_empty() => cfg.socket_path
    None => @config.default_ssh_socket_path(home)
  }
  let control_socket = control_arg.unwrap_or(
    @config.default_control_socket_path(home),
  )
  guard listen("ssh", ssh_socket) is Some(ssh_server) else { @env.exit(1) }
  guard listen("control", control_socket) is Some(control_server) else {
    ssh_server.close()
    @env.exit(1)
  }
  let close_listeners = () => {
    ssh_server.close()
    control_server.close()
  }
  defer close_listeners()
  let rt = @daemon.AgentRuntime::new(cfg)
  rt.load_touchid(control_socket)
  for operation in ["list", "sign", "read", "totp", "write"] {
    rt.policy.allow("*", operation)
  }
  println("mbw-agent: locked (vault keys not loaded)")
  println("ssh socket: \{ssh_socket}")
  println("control: \{control_socket}")

  @async.with_task_group() <| group => {
    fn serve(
      server : @uds.UdsServer,
      handle : async (@raw_fd.RawFdStream) -> Unit,
    ) -> Unit {
      group.spawn_bg(no_wait=true) <| () => {
        while rt.running {
          guard server.try_accept() is Some(fd) else {
            @async.sleep(cfg.accept_interval_ms)
            continue
          }
          // A disconnected client ends just its own task, never the listener.
          group.spawn_bg(no_wait=true, allow_failure=true) <| () => {
            let stream = @raw_fd.RawFdStream::RawFdStream(fd)
            defer stream.close()
            handle(stream)
          }
        }
      }
    }
    serve(ssh_server, stream => serve_ssh_connection(rt, stream))
    serve(control_server, stream => {
      serve_control_connection(rt, stream, close_listeners)
    })
    while rt.running {
      @async.sleep(1000)
      rt.check_timeout()
    }
  }
  println("mbw-agent: stopped")
}
