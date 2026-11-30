///| Guard: verify the control protocol is length-prefixed on both sides.

///|
/// Prevents silent regressions (e.g., moon fmt reverting edits).
async fn main {
  let base = "/home/ubuntu/mbw"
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
  if cli_src.contains("~/.local/bin") {
    println(
      "FAIL: auto-spawn includes ~/.local/bin (master password theft risk)",
    )
    println(
      "  Remove 'home + \"/local/bin/mbw-agent\"' from ensure_agent candidates",
    )
    @env.exit(1)
  }
  println("OK: auto-spawn excludes ~/.local/bin (user-writable path)")

  println("protocol_check: PASS")
}
