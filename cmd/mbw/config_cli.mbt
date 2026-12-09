///|
async fn config_values() -> Map[String, Json] {
  let path = config_path()
  if !@fs.exists(path) {
    return {}
  }
  guard @json.parse(@fs.read_text(path), reject_duplicate_keys=true)
    is Object(values) else {
    fail("configuration must be a JSON object")
  }
  values
}

///|
fn setting_value(key : String, value : String) -> Json raise {
  match key {
    "base_url" => {
      ignore(@config.parse_config({ "base_url": value, "email": "" }))
      Json::string(value)
    }
    "email" if !value.is_empty() => Json::string(value)
    "lock_timeout" | "accept_interval_ms" => {
      let number = @string.parse_int(value)
      if number < 0 || (key == "accept_interval_ms" && number == 0) {
        fail("invalid numeric setting")
      }
      ToJson::to_json(number)
    }
    _ => fail("unknown setting or invalid value")
  }
}

///|
async fn change_config(key : String, value : Json?) -> Unit {
  if agent_running() {
    fail("stop the agent before changing settings")
  }
  let values = config_values()
  if value is Some(item) {
    values.set(key, item)
  } else {
    values.remove(key)
  }
  let path = config_path()
  let directory = @env.get_env_var("HOME").unwrap_or(".") + "/.config/mbw"
  @fs.mkdir(directory, permission=0o700, recursive=true, allow_existing=true)
  let temp = path + ".new"
  @fs.write_text(
    temp,
    Json::object(values).stringify(),
    permission=0o600,
    create_mode=CreateNew,
  )
  defer @fs.remove(temp, allow_missing=true)
  @fs.rename(temp, path, replace=true)
}

///|
async fn config_command(args : Array[String]) -> Int32 {
  try {
    match args {
      ["config"] | ["config", "show"] => {
        let values = config_values()
        for
          (key, default_value) in [
            ("base_url", "(not set)"),
            ("email", "(not set)"),
            ("lock_timeout", "3600"),
            ("accept_interval_ms", "20"),
          ] {
          let value = match values.get(key) {
            Some(String(s)) => s
            Some(other) => other.stringify()
            None => default_value
          }
          println("\{key}: \{value}")
        }
        0
      }
      ["config", "set", key, value] => {
        change_config(key, Some(setting_value(key, value)))
        0
      }
      [
        "config",
        "unset",
        "base_url"
        | "email"
        | "lock_timeout"
        | "accept_interval_ms" as key,
      ] => {
        change_config(key, None)
        0
      }
      _ => fail_with("usage: mbw config show | set <key> <value> | unset <key>")
    }
  } catch {
    _ =>
      fail_with(
        "could not update or read settings (check the value, config file, and stop-agent)",
      )
  }
}
