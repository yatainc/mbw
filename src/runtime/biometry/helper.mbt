///| Biometry interface (Phase C).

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
/// Get the path to the mbw-se-helper binary, if available.
async fn se_helper_path() -> String? {
  // Explicit override
  match @env.get_env_var("MBW_SE_HELPER") {
    Some(path) => if @fs.exists(path) { Some(path) } else { None }
    None => {
      // Common locations
      let home = match @env.get_env_var("HOME") {
        Some(h) => h
        None => return None
      }
      let candidates : Array[String] = [
        home + "/.local/bin/mbw-se-helper",
        "/usr/local/bin/mbw-se-helper",
        "/opt/homebrew/bin/mbw-se-helper",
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

///| Unwrap the vault key via Secure Enclave (macOS).

///| Input: base64-encoded encrypted vault key.

///| Output: the decrypted vault key bytes, or None on failure.

///|
/// Triggers Touch ID on macOS (via the helper's biometryCurrentSet).
pub async fn se_unwrap(encrypted_b64 : String) -> Bytes? {
  let helper = match se_helper_path() {
    Some(h) => h
    None => return None // not on macOS or helper not installed
  }

  // Run: mbw-se-helper unwrap <b64_ciphertext>
  let result = @process.run(
    helper,
    ["unwrap", encrypted_b64],
    stdout=@process.Collect,
    stderr=@process.Collect,
  ) catch {
    _ => return None
  }

  if result.exit_code != 0 {
    return None
  }

  // Parse base64 from stdout
  let stdout_text = result.stdout_text() catch { _ => return None }
  let trimmed = stdout_text.trim()
  if trimmed.length() == 0 {
    return None
  }

  // Decode base64
  let plain = @base64.decode(trimmed) catch { _ => return None }
  Some(plain)
}

///| Wrap data with the SE public key (macOS, no Touch ID needed).

///| Input: plaintext bytes + base64 public key.

///|
/// Output: base64-encoded ciphertext, or None on failure.
pub async fn se_wrap(plaintext : Bytes, public_key_b64 : String) -> String? {
  let helper = match se_helper_path() {
    Some(h) => h
    None => return None
  }

  let plaintext_b64 = @base64.encode(plaintext)
  let result = @process.run(
    helper,
    ["wrap", public_key_b64, plaintext_b64],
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

///| Generate a new SE key pair (macOS).

///|
/// Returns the base64 public key, or None on failure.
pub async fn se_generate() -> String? {
  let helper = match se_helper_path() {
    Some(h) => h
    None => return None
  }

  let result = @process.run(
    helper,
    ["generate"],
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
