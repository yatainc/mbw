///| Guard: verify the control protocol is length-prefixed on both sides.

///|
/// Prevents silent regressions (e.g., moon fmt reverting edits).
async fn main {
  // R6-1 fix: use MBW_REPO env or current working directory
  let base : String = match @env.get_env_var("MBW_REPO") {
    Some(b) => b
    None => ""
  }
  // Check 1: CLI sends length-prefixed
  let cli_src = @fs.read_text(base + "/cmd/mbw/main.mbt") catch {
    _ => {
      println("FAIL: cannot read cmd/mbw/main.mbt")
      @env.exit(1)
    }
  }
  let has_length_prefix_send = cli_src.contains("M-R3-8") &&
    cli_src.contains("body.length()") &&
    cli_src.contains("stream.write(body)")
  if !has_length_prefix_send {
    println("FAIL: CLI send_control is NOT length-prefixed (M-R3-8 regression)")
    @env.exit(1)
  }
  println("OK: CLI sends length-prefixed requests")
  // Check 2: Agent reads length-prefixed
  let agent_src = @fs.read_text(base + "/cmd/mbw-agent/main.mbt") catch {
    _ => {
      println("FAIL: cannot read cmd/mbw-agent/main.mbt")
      @env.exit(1)
    }
  }
  let has_length_prefix_read = agent_src.contains("M-R3-8") &&
    agent_src.contains("read_request")
  if !has_length_prefix_read {
    println("FAIL: Agent read is NOT length-prefixed (M-R3-8 regression)")
    @env.exit(1)
  }
  println("OK: Agent reads length-prefixed requests")
  // Check 3: Response is length-prefixed
  let has_response_prefix = agent_src.contains("body.length()") &&
    cli_src.contains("read_exactly")
  if !has_response_prefix {
    println("FAIL: Response is NOT length-prefixed (H-7 regression)")
    @env.exit(1)
  }
  println("OK: Response is length-prefixed")
  // P0-1 guard: auto-spawn must NOT include ~/.local/bin (user-writable)
  // Check for the specific user-writable path pattern (not /usr/local/bin which is admin-owned)
  // R6-1 fix: check for "/.local/bin" (matches both "~/.local/bin" literal
  // and 'home + "/.local/bin"' concatenated patterns)
  if cli_src.contains("/.local/bin") {
    println(
      "FAIL: auto-spawn includes ~/.local/bin (master password theft risk)",
    )
    println(
      "  Remove 'home + \"/local/bin/mbw-agent\"' from ensure_agent candidates",
    )
    @env.exit(1)
  }
  println("OK: auto-spawn excludes ~/.local/bin (user-writable path)")

  // R6-1: guard se_helper_path too (biometry/helper.mbt)
  let bio_src = @fs.read_text(base + "/src/runtime/biometry/helper.mbt") catch {
    _ => {
      println("FAIL: cannot read biometry/helper.mbt")
      @env.exit(1)
    }
  }
  if bio_src.contains("/.local/bin") {
    println("FAIL: se_helper_path includes ~/.local/bin (TCB integrity risk)")
    @env.exit(1)
  }
  println("OK: se_helper_path excludes ~/.local/bin")

  println("protocol_check: PASS")
}
