///| JSON configuration + password sources (P1.10). Mirrors the AGENTS.md
///| spec: single JSON file, password via env/file/stdn (pinentry NOT
///| implemented — bw's --passwordenv/--passwordfile pattern).

///| The mbw configuration.
pub(all) struct Config {
  ///| Vaultwarden / Bitwarden server base URL (e.g. "http://127.0.0.1:8443").
  base_url : String
  ///| Account email.
  email : String
  ///| Agent socket path.
  socket_path : String
  ///| Lock timeout in seconds (0 = never lock).
  lock_timeout : Int
  ///| Accept poll interval in milliseconds.
  accept_interval_ms : Int
}

pub const DEFAULT_CONFIG_PATH : String = "~/.config/mbw/config.json"

pub suberror ConfigError {
  ///| JSON parse error or missing required field.
  BadConfig(String)
  ///| The password source was invalid (env var not set, file not readable).
  PasswordSource(String)
}

///| Parse a config from JSON.
pub fn parse_config(j : @json.Json) -> Config raise ConfigError {
  let get_str = (key : String) => {
    if j is Object(obj) && obj.get(key) is Some(String(s)) {
      s
    } else {
      raise BadConfig("missing field: \{key}")
    }
  }
  let get_int = (key : String, default : Int) => {
    if j is Object(obj) && obj.get(key) is Some(Number(n, ..)) {
      n.to_int()
    } else {
      default
    }
  }
  {
    base_url: get_str("base_url"),
    email: get_str("email"),
    socket_path: get_str("socket_path"),
    lock_timeout: get_int("lock_timeout", 3600),
    accept_interval_ms: get_int("accept_interval_ms", 20),
  }
}

///| Serialize a config to JSON.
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
///| - stdin: read a line from standard input
pub async fn read_password(
  env_var : String?,
  file_path : String?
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
          let content = try @fs.read_text(path) catch {
            _ => raise PasswordSource("cannot read password file: \{path}")
          }
          let b = @utf8.encode(content)
          let mut end = 0
          while end < b.length() && b[end] != b'\n' && b[end] != b'\r' {
            end = end + 1
          }
          try @utf8.decode(b[0:end]) catch { _ => "" }
        }
        None => {
          // stdin: read a line via process (echo -n "" trick won't work; just fail)
          raise PasswordSource("stdin password input not supported in this build — use MBW_PASSWORD or --passwordfile")
        }
      }
  }
}



///| C stub: read a line from stdin (returns byte count, 0 on EOF).
///| Simple synchronous read for CLI password input.
