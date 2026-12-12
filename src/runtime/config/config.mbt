///|
pub const DEFAULT_LOCK_TIMEOUT = 3600

///|
pub const DEFAULT_ACCEPT_INTERVAL_MS = 20

///|
#derive(ToJson)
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
pub suberror ConfigError {
  /// JSON parse error or missing required field.
  BadConfig(String)
  /// The password source was invalid (env var not set, file not readable).
  PasswordSource(String)
}

///|
pub fn default_config_path() -> String {
  @env.get_env_var("HOME").unwrap_or(".") + "/.config/mbw/config.json"
}

///|
/// Both preflight and daemon startup must agree on the effective settings.
pub async fn load(path : String) -> Result[Config, String] {
  let text = @fs.read_text(path) catch {
    _ => return Err("cannot read config \{path}")
  }
  let json = @json.parse(text, reject_duplicate_keys=true) catch {
    _ => return Err("invalid JSON in \{path}")
  }
  Ok(parse_config(json)) catch {
    BadConfig(message) => Err(message)
    _ => Err("config parse failed")
  }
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
  let get_int = (key : String, default : Int32, minimum : Int32) => {
    guard j is Object(obj) && obj.get(key) is Some(value) else {
      return default
    }
    let n : Int32 = @json.from_json(value) catch {
      _ => raise BadConfig("expected integer: \{key}")
    }
    guard n >= minimum else {
      raise BadConfig("\{key} must be at least \{minimum}")
    }
    n
  }
  let base_url = get_str("base_url")
  if !valid_base_url(base_url) {
    raise BadConfig(
      "base_url must be an HTTPS URL (HTTP is only allowed for loopback)",
    )
  }
  let email = get_str("email").trim()
  guard !email.is_empty() else { raise BadConfig("missing field: email") }
  {
    base_url,
    email: email.to_owned(),
    socket_path: match j {
      { "socket_path": String(""), .. } => ""
      { "socket_path": String(path), .. } if valid_socket_path(path) => path
      { "socket_path": _, .. } =>
        raise BadConfig("socket_path must be an absolute file path")
      _ => ""
    },
    lock_timeout: get_int("lock_timeout", DEFAULT_LOCK_TIMEOUT, 0),
    accept_interval_ms: get_int(
      "accept_interval_ms",
      DEFAULT_ACCEPT_INTERVAL_MS,
      1,
    ),
  }
}

///|
pub fn valid_socket_path(path : String) -> Bool {
  path.has_prefix("/") && !path.has_suffix("/") && !path.contains("\u0000")
}

///|
pub fn valid_base_url(url : String) -> Bool {
  guard url.split_once("://") is Some((scheme, rest)) else { return false }
  if rest.contains("?") ||
    rest.contains("#") ||
    rest.contains("\\") ||
    rest.iter().any(c => c <= ' ' || c == '\u007f') {
    return false
  }
  let authority = rest.split_once("/").map(parts => parts.0).unwrap_or(rest)
  if authority.is_empty() || authority.contains("@") {
    return false
  }
  if scheme == "https" {
    return true
  }
  if scheme != "http" {
    return false
  }
  for host in ["localhost", "127.0.0.1", "[::1]"] {
    if authority == host {
      return true
    }
    if authority.strip_prefix(host + ":") is Some(port) &&
      !port.is_empty() &&
      port.iter().all(c => c >= '0' && c <= '9') {
      let n = @string.parse_uint(port) catch { _ => return false }
      return n > 0 && n <= 65535U
    }
  }
  false
}

///|
/// Serialize a config to JSON.
pub fn config_to_json(c : Config) -> @json.Json {
  ToJson::to_json(c)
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

///|
/// Configuring the SSH socket does not move the control socket.
pub fn default_ssh_socket_path(home : String) -> String {
  home + "/.config/mbw/agent.sock"
}

///|
pub fn default_control_socket_path(home : String) -> String {
  home + "/.config/mbw/control.sock"
}
