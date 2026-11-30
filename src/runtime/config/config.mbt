///| JSON configuration + password sources (P1.10). Mirrors the AGENTS.md

///| spec: single JSON file, password via env/file/stdn (pinentry NOT

///| implemented — bw's --passwordenv/--passwordfile pattern).

///|
/// The mbw configuration.
pub(all) struct Config {
  /// Vaultwarden / Bitwarden server base URL (e.g. "http://127.0.0.1:8443").
  base_url : String
  /// Account email.
  email : String
  /// Agent socket path.
  socket_path : String
  /// Lock timeout in seconds (0 = never lock).
  lock_timeout : Int32
  /// Accept poll interval in milliseconds.
  accept_interval_ms : Int32
}

///|
pub const DEFAULT_CONFIG_PATH : String = "~/.config/mbw/config.json"

///|
pub suberror ConfigError {
  /// JSON parse error or missing required field.
  BadConfig(String)
  /// The password source was invalid (env var not set, file not readable).
  PasswordSource(String)
}

///|
/// Parse a config from JSON.
pub fn parse_config(j : @json.Json) -> Config raise ConfigError {
  let get_str = (key : String) => {
    if j is Object(obj) && obj.get(key) is Some(String(s)) {
      s
    } else {
      raise BadConfig("missing field: \{key}")
    }
  }
  let get_int = (key : String, default : Int32) => {
    if j is Object(obj) && obj.get(key) is Some(Number(n, ..)) {
      n.to_int()
    } else {
      default
    }
  }
  let base_url = get_str("base_url")
  // H3 fix: http:// is only allowed for localhost (loopback).
  // A non-local http URL means MITM can steal the auth hash.
  if !validate_scheme(base_url) {
    raise BadConfig(
      "base_url must use https:// (http:// is only allowed for localhost/127.0.0.1/::1), got: \{base_url}",
    )
  }
  {
    base_url,
    email: get_str("email"),
    socket_path: get_str("socket_path"),
    lock_timeout: get_int("lock_timeout", 3600),
    accept_interval_ms: get_int("accept_interval_ms", 20),
  }
}

///|
/// H3: Reject http:// unless the host is localhost, 127.0.0.1, or ::1.
fn validate_scheme(url : String) -> Bool {
  let b = @utf8.encode(url)
  // https:// prefix check
  let https_prefix = @utf8.encode("https://")
  if b.length() >= https_prefix.length() {
    let mut is_match = true
    for i = 0; i < https_prefix.length(); i = i + 1 {
      if b[i] != https_prefix[i] {
        is_match = false
      }
    }
    if is_match {
      return true
    }
  }
  // http:// prefix check
  let http_prefix = @utf8.encode("http://")
  if b.length() >= http_prefix.length() {
    let mut is_match = true
    for i = 0; i < http_prefix.length(); i = i + 1 {
      if b[i] != http_prefix[i] {
        is_match = false
      }
    }
    if is_match {
      // extract the host (after "http://", up to : or /)
      let mut host_end = http_prefix.length()
      while host_end < b.length() && b[host_end] != b':' && b[host_end] != b'/' {
        host_end = host_end + 1
      }
      let host : String = @utf8.decode(b[http_prefix.length():host_end]) catch {
        _ => ""
      }
      return host == "localhost" ||
        host == "127.0.0.1" ||
        host == "::1" ||
        host == "[::1]"
    }
  }
  false // not http or https
}

///|
/// Serialize a config to JSON.
pub fn config_to_json(c : Config) -> @json.Json {
  let m : Map[String, @json.Json] = Map([])
  m.set("base_url", @json.to_json(c.base_url))
  m.set("email", @json.to_json(c.email))
  m.set("socket_path", @json.to_json(c.socket_path))
  m.set("lock_timeout", @json.to_json(c.lock_timeout))
  m.set("accept_interval_ms", @json.to_json(c.accept_interval_ms))
  @json.to_json(m)
}

///| Load the master password from one of three sources:

///| - env: the named environment variable

///| - file: read the first line of the file

///|
/// - stdin: read a line from standard input
pub async fn read_password(
  env_var : String?,
  file_path : String?,
) -> String raise ConfigError {
  match env_var {
    Some(v) =>
      match @env.get_env_var(v) {
        Some(pw) => pw
        None => raise PasswordSource("env var not set: \{v}")
      }
    None =>
      match file_path {
        Some(path) => {
          // file: read first line (bw's --passwordfile semantics)
          let content = @fs.read_text(path) catch {
            _ => raise PasswordSource("cannot read password file: \{path}")
          }
          let b = @utf8.encode(content)
          let mut end = 0
          while end < b.length() && b[end] != b'\n' && b[end] != b'\r' {
            end = end + 1
          }
          @utf8.decode(b[0:end]) catch {
            _ => ""
          }
        }
        None =>
          // stdin: read a line via process (echo -n "" trick won't work; just fail)
          raise PasswordSource(
            "stdin password input not supported in this build — use MBW_PASSWORD or --passwordfile",
          )
      }
  }
}

///| C stub: read a line from stdin (returns byte count, 0 on EOF).

///| Simple synchronous read for CLI password input.

///| M-R3-6: single source of truth for socket paths.

///| socket_path in the config is the SSH agent socket.

///|
/// control socket is derived (same directory, .control suffix).
pub fn default_ssh_socket_path(home : String) -> String {
  home + "/.config/mbw/agent.sock"
}

///|
pub fn default_control_socket_path(home : String) -> String {
  home + "/.config/mbw/control.sock"
}

///| L-R3-16: Resolve HOME once, shared by all binaries.

///|
/// Returns None if HOME is not set (safer than "." fallback).
pub fn home_dir() -> String? {
  @env.get_env_var("HOME")
}
