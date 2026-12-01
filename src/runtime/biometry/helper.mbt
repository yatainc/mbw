///| Biometry interface (Phase C — NOT yet wired to UNLOCK).

///| The se_unwrap/se_wrap functions exist but are not called from

///| any production path. Wiring is P2E (Mac). See AGENTS.md.

///|

///| On macOS: invokes the `mbw-se-helper` Swift binary as a subprocess

///| to unwrap the vault key via Secure Enclave + Touch ID.

///| On Linux: no-op (returns None; the caller falls back to password).

///|

///| The helper protocol is base64 via command-line arguments and stdout:

///|   `mbw-se-helper unwrap <b64_ciphertext>` → prints b64(plaintext)

///|   `mbw-se-helper wrap <b64_pubkey> <b64_plain>` → prints b64(ciphertext)

///|   `mbw-se-helper generate` → prints b64(public_key)

///|

///| Ciphertext passed via argv is safe (it's encrypted).

///| Plaintext output arrives via a kernel pipe (not visible in ps).

///|

///| NOTE (H-4): se_wrap currently passes plaintext via argv — visible in

///| ps. This is a known issue to fix in P2E (needs stdin piping, which

///| MoonBit's @process doesn't support yet). se_unwrap (the common path)

///| only passes ciphertext via argv and is safe.

///|
/// Get the path to the mbw-se-helper binary, if available.
async fn se_helper_path() -> String? {
  match @env.get_env_var("MBW_SE_HELPER") {
    Some(path) => if @fs.exists(path) { Some(path) } else { None }
    None => {
      // P0-1: user-writable paths removed. MBW_SE_HELPER env for dev.
      let candidates : Array[String] = [
        "/usr/local/bin/mbw-se-helper", "/opt/homebrew/bin/mbw-se-helper",
      ]
      for c in candidates {
        if @fs.exists(c) {
          return Some(c)
        }
      }
      None
    }
  }
}

///|
/// Check if the SE helper is available.
pub async fn se_helper_available() -> Bool {
  se_helper_path() is Some(_)
}

///| Run the helper with args and return trimmed stdout (M-2 fix:

///|
/// shared subprocess invocation — was 3x duplicated).
async fn run_helper(args : Array[String]) -> String? {
  let helper = match se_helper_path() {
    Some(h) => h
    None => return None // not on macOS or helper not installed
  }
  let result = @process.run(
    helper,
    args,
    stdout=@process.Collect,
    stderr=@process.Collect,
  ) catch {
    _ => return None
  }
  if result.exit_code != 0 {
    return None
  }
  let stdout_text = result.stdout_text() catch { _ => return None }
  let trimmed = stdout_text.trim()
  if trimmed.length() == 0 {
    return None
  }
  Some(trimmed.to_owned())
}

///|
/// Unwrap the vault key via Secure Enclave (macOS, triggers Touch ID).
pub async fn se_unwrap(encrypted_b64 : String) -> Bytes? {
  let out = run_helper(["unwrap", encrypted_b64])
  match out {
    Some(b64) => Some(@base64.decode(b64)) catch { _ => None }
    None => None
  }
}

///|
/// Wrap data with the SE public key (macOS, no Touch ID needed).
pub async fn se_wrap(plaintext : Bytes, public_key_b64 : String) -> String? {
  run_helper(["wrap", public_key_b64, @base64.encode(plaintext)])
}

///|
/// Generate a new SE key pair (macOS).
pub async fn se_generate() -> String? {
  run_helper(["generate"])
}
