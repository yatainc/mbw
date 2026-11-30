///| mbw-agent — the ssh-agent daemon (P1.6 scope: keys from OpenSSH files;
///| vault-backed keys arrive with the bitwarden/api layer).
///|
///| Usage: mbw-agent --socket <path> [--key <openssh-private-key-file>]...
///| The socket path is also printed on stdout so callers can parse it.

fn usage() -> Unit {
  println("usage: mbw-agent --socket <path> [--key <file>]...")
}

fn be_u32(b : Bytes) -> Int {
  ((b[0].to_uint() << 24) |
    ((b[1].to_uint() << 16) & 0xFF0000U) |
    ((b[2].to_uint() << 8) & 0xFF00U) |
    (b[3].to_uint() & 0xFFU)).reinterpret_as_int()
}

///| Read one request frame from the stream: u32 length + body.
async fn read_frame(
  stream : @raw_fd.RawFdStream
) -> Bytes? {
  let header = try stream.read_exactly(4) catch { _ => return None }
  let len = be_u32(header)
  if len < 1 || len > 262144 {
    return None // protocol violation: drop the connection
  }
  let body = try stream.read_exactly(len) catch { _ => return None }
  Some(body)
}

///| Serve one connection: read frames, dispatch, write responses, until
///| EOF or protocol violation.
async fn serve_connection(
  store : @agent.AgentKeyStore,
  policy : @policy.Policy,
  audit_log : @policy.AuditLog,
  fd : @types.Fd
) -> Unit {
  let stream = try {
    @raw_fd.RawFdStream::RawFdStream(fd)
  } catch {
    _ => return
  }
  // N-2 fix: always close the stream on exit (prevents fd leak)
  defer stream.close()
  while true {
    let body = match (read_frame(stream)) {
      Some(b) => b
      None => return
    }
    // H2/C-1 fix: use the policy-aware dispatcher (audit + policy check)
    let response = @agent.handle_request_with_policy(store, policy, audit_log, body)
    let frame = @msg.encode_response(response)
    try {
      stream.write(frame)
    } catch {
      _ => return
    }
  }
}

fn parse_args(
  args : Array[String]
) -> (String?, Array[String]) {
  let mut socket : String? = None
  let keys : Array[String] = []
  let mut i = 0
  while i < args.length() {
    let arg = args[i]
    if arg == "--socket" {
      if i + 1 < args.length() {
        socket = Some(args[i + 1])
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
  (socket, keys)
}

async fn main {
  let args = @env.args()
  let (socket, key_files) = parse_args(args)
  let socket_path = match socket {
    Some(p) => p
    None => {
      usage()
      return
    }
  }
  if key_files.length() == 0 {
    usage()
    return
  }
  let store = @agent.AgentKeyStore::new()
  for file in key_files {
    let text = @fs.read_text(file)
    // comment: the file's basename-ish label; keep it simple — the whole
    // path is too noisy, so use the file name.
    // comment = basename of the key file
    let b = @utf8.encode(file)
    let mut slash : Int = -1
    for i = 0; i < b.length(); i = i + 1 {
      if b[i] == b'/' {
        slash = i
      }
    }
    let comment : String = if slash >= 0 {
      try @utf8.decode(b[slash + 1:]) catch { _ => "key" }
    } else {
      file
    }
    try {
      // prefer the key's own embedded comment; fall back to the filename
      let effective : String = try {
        let (_, embedded) = @keys.parse_openssh_private_with_comment(text)
        embedded
      } catch {
        _ => ""
      }
      let use_comment : String = if effective.length() > 0 {
        effective
      } else {
        comment
      }
      store.add_openssh(text, use_comment)
    } catch {
      e => {
        let what : String = match e {
          @agent.BadKey(m) => "bad key \{file}: \{m}"
          _ => "failed to load \{file}"
        }
        println("\{what}")
        return
      }
    }
  }
  @uds.uds_remove(socket_path)
  let server : @uds.UdsServer = try {
    @uds.UdsServer::listen(socket_path)
  } catch {
    e => {
      let what : String = match e {
        @uds.OsError(n) => "listen failed (errno \{n})"
        @uds.BadPath => "bad socket path"
      }
      println(what)
      return
    }
  }
  println("mbw-agent: \{store.entries.length()} key(s) on \{socket_path}")

  // C-1 fix: wire policy and audit into the signing path
  let policy = @policy.Policy::new()
  policy.allow("*", "list")
  policy.allow("*", "sign")
  let audit_log = @policy.AuditLog::new()
  try {
    server.serve(20, fd => serve_connection(store, policy, audit_log, fd))
  } catch {
    _ => println("serve exited")
  }
}
