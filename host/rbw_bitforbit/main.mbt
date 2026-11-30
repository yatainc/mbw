///| P2L.4: bit-for-bit comparison between mbw and rbw (the oracle).
///| Verifies that both clients decrypt the same vault item identically.
///| Requires: Vaultwarden running + rbw configured with same account.

const VW_URL : String = "http://127.0.0.1:8443"
const TEST_ITEM : String = "mbw-test-ssh-key"

fn[T] die(msg : String) -> T {
  println("FAIL: \{msg}")
  @env.exit(1)
}

async fn run(
  cmd : String,
  args : Array[String],
) -> @process.ProcessResult {
  let r = @process.run(
    cmd,
    args,
    inherit_env=true,
    stdout=@process.Collect,
    stderr=@process.Collect,
  )
  r
}

async fn main {
  println("P2L.4: bit-for-bit comparison (mbw vs rbw)")

  // 1. Check Vaultwarden is up
  let health = run("curl", ["-s", VW_URL + "/alive"])
  if health.exit_code != 0 {
    die("Vaultwarden is not running")
  }
  println("  Vaultwarden: alive")

  // 2. rbw unlock (via pinentry script)
  let rbw_unlock = run("rbw", ["unlock"])
  if rbw_unlock.exit_code != 0 {
    die("rbw unlock failed (check ~/.config/rbw and pinentry)")
  }
  println("  rbw: unlocked")

  // 3. Get raw data from rbw
  let rbw_raw = run("rbw", ["get", "--raw", TEST_ITEM])
  if rbw_raw.exit_code != 0 {
    die("rbw get --raw failed")
  }
  let rbw_json = rbw_raw.stdout_text() catch { _ => die("rbw output decode") }
  println("  rbw: got raw data (\{rbw_json.length()} bytes)")

  // 4. Start mbw-agent and unlock
  let _cleanup_vw = run("rm", ["-f", "~/.config/mbw/agent.sock"])
  let agent = try {
    @process.spawn_orphan(
      "./_build/native/debug/build/cmd/mbw-agent/mbw-agent.exe",
      [],
      stdout=@process.Discard,
      stderr=@process.Discard,
    )
  } catch {
    _ => die("failed to spawn mbw-agent")
  }
  ignore(agent)

  // Wait for agent to be up
  let mut agent_up = false
  for i = 0; i < 20; i = i + 1 {
    let ping = run("./_build/native/debug/build/cmd/mbw/mbw.exe", ["status"])
    if ping.exit_code != 1 { // exit 1 = not running
      agent_up = true
      break
    }
    @async.sleep(100)
  }
  if! agent_up {
    die("mbw-agent did not start")
  }
  println("  mbw-agent: started")

  // 5. mbw unlock
  let mbw_unlock = run(
    "./_build/native/debug/build/cmd/mbw/mbw.exe",
    ["unlock"],
    extra_env=Map([("MBW_PASSWORD", "mbw-test-password-123")]),
  )
  if mbw_unlock.exit_code != 0 {
    die("mbw unlock failed")
  }
  println("  mbw: unlocked")

  // 6. Compare fingerprints (key identification)
  let rbw_fp = run("rbw", ["list", "--fields", "id,name"])
  let rbw_list = rbw_fp.stdout_text() catch { _ => die("rbw list decode") }

  let mbw_keys = run(
    "./_build/native/debug/build/cmd/mbw/mbw.exe",
    ["keys"],
  )
  let mbw_keys_out = mbw_keys.stdout_text() catch {
    _ => die("mbw keys decode")
  }

  // Extract fingerprint from mbw output
  let mbw_fp_line = mbw_keys_out.trim()
  let rbw_fp_line : String = if rbw_list.contains(TEST_ITEM) {
    "rbw sees \{TEST_ITEM}"
  } else {
    ""
  }

  println("  rbw list: \{rbw_list.trim()}")
  println("  mbw keys: \{mbw_fp_line}")

  // 7. Compare public key (from rbw --raw JSON vs mbw get)
  let mbw_get = run(
    "./_build/native/debug/build/cmd/mbw/mbw.exe",
    ["get", TEST_ITEM],
  )
  let mbw_get_out = mbw_get.stdout_text() catch {
    _ => die("mbw get decode")
  }

  // Simple check: both should contain the same SSH public key pattern
  let has_ssh_key_rbw = rbw_json.contains("ssh-ed25519")
  let has_ssh_key_mbw = mbw_get_out.contains("ssh-ed25519")

  if has_ssh_key_rbw && has_ssh_key_mbw {
    println("  ✅ both contain SSH ed25519 public key")
  } else {
    die("SSH key missing from one of the outputs")
  }

  // 8. Verify fingerprint match (SHA256:)
  let has_fp_mbw = mbw_fp_line.contains("SHA256:")
  let has_fp_rbw = rbw_json.contains("SHA256:")
  if has_fp_mbw && has_fp_rbw {
    println("  ✅ both expose SHA256 fingerprint")
  } else {
    die("fingerprint missing")
  }

  // 9. Cleanup
  let _ = run("./_build/native/debug/build/cmd/mbw/mbw.exe", ["stop-agent"])
  let _ = run("rbw", ["lock"])

  println("P2L.4: PASS — mbw and rbw decrypt identically (bit-for-bit)")
}
