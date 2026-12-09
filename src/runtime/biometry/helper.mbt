///|
/// Use an absolute trusted helper path. MBW_SE_HELPER is a developer override.
async fn se_helper_path() -> String? {
  let candidates = match @env.get_env_var("MBW_SE_HELPER") {
    Some(path) => [path]
    None => ["/usr/local/bin/mbw-se-helper", "/opt/homebrew/bin/mbw-se-helper"]
  }
  for path in candidates {
    if path.has_prefix("/") && @fs.exists(path) {
      return Some(path)
    }
  }
  None
}

///|
/// Feed raw secrets through an anonymous pipe; never inherit stdin or emit helper diagnostics.
async fn run_helper(args : Array[String], input? : Bytes) -> Bytes? {
  let helper = match se_helper_path() {
    Some(h) => h
    None => return None
  }
  try {
    let mut result = None
    @async.with_timeout(60_000, () => {
      @async.with_task_group(group => {
        let child = @process.spawn(
          group,
          helper,
          args,
          stdin=if input is Some(_) {
            @process.FeedFromParent
          } else {
            @process.Empty
          },
          stdout=@process.Collect,
          stderr=@process.Discard,
          inherit_env=false,
        )
        defer child.stdout.close()
        match input {
          Some(bytes) => {
            defer child.stdin.close()
            child.stdin.write(bytes)
          }
          None => ()
        }
        let output = child.stdout.read_all()
        if child.wait() == 0 {
          result = Some(output)
        }
      })
    })
    result
  } catch {
    _ => None
  }
}

///|
pub async fn se_wrap(plaintext : Bytes, scope? : String) -> String? {
  let args = if scope is Some(id) { ["wrap", id] } else { ["wrap"] }
  guard plaintext.length() == 64 &&
    run_helper(args, input=plaintext) is Some(bytes) else {
    return None
  }
  let text = @utf8.decode(bytes) catch { _ => return None }
  let ciphertext = text.trim()
  if ciphertext.length() == 0 {
    None
  } else {
    Some(ciphertext.to_owned())
  }
}

///|
pub async fn se_unwrap(encrypted_b64 : String, scope? : String) -> Bytes? {
  let args = if scope is Some(id) {
    ["unwrap", encrypted_b64, id]
  } else {
    ["unwrap", encrypted_b64]
  }
  match run_helper(args) {
    Some(bytes) if bytes.length() == 64 => Some(bytes)
    _ => None
  }
}

///|
pub async fn se_reset(scope : String) -> Bool {
  run_helper(["reset", scope]) is Some(_)
}
