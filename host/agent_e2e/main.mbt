///| Verify loop: mbw-agent + OpenSSH's ssh-add, end to end.

///| 1. generate a fresh ed25519 key with ssh-keygen

///| 2. spawn the built native mbw-agent with that key

///| 3. `ssh-add -l` — the listing must show exactly our fingerprint and

///|    comment (transcript assert, not self-report)

///| 4. `ssh-add -T key.pub` — OpenSSH signs a random challenge through the

///|    agent and verifies it

///| 5. (negative) `ssh-add -l` against a dead agent must fail

///|
/// Usage: nix develop -c moon run host/agent_e2e
const AGENT_BIN : String = "./_build/native/debug/build/cmd/mbw-agent/mbw-agent.exe"

///|
/// The n-th whitespace-separated field of a line.
fn nth_field(line : String, n : Int32) -> String {
  let b = @utf8.encode(line)
  let mut fields : Int32 = 0
  let mut start : Int32 = -1
  let mut i : Int32 = 0
  while i <= b.length() {
    let at_end = i == b.length()
    let is_ws = !at_end && (b[i] == b' ' || b[i] == b'\t' || b[i] == b'\n')
    if !is_ws {
      if start < 0 {
        start = i
      }
    } else if start >= 0 {
      if fields == n {
        return @utf8.decode(b[start:i]) catch { _ => "" }
      }
      fields = fields + 1
      start = -1
    }
    i = i + 1
  }
  ""
}

///|
async fn die(msg : String) -> Unit {
  // kill any orphaned e2e agent so the output pipe is released
  let _ = @process.run(
    "pkill",
    ["-f", "mbw-agent.exe --socket /tmp/mbw_agent_e2e"],
    stdout=@process.Collect,
    stderr=@process.Collect,
  )
  println("FAIL: \{msg}")
  @env.exit(1)
}

///|
async fn run(
  cmd : String,
  args : Array[String],
  env : Map[String, String],
) -> @process.ProcessResult {
  let r = @process.run(
    cmd,
    args,
    extra_env=env,
    inherit_env=true,
    stdout=@process.Collect,
    stderr=@process.Collect,
  )
  if r.exit_code == 127 {
    die("failed to run \{cmd}")
  }
  r
}

///|
async fn wait_for_socket(path : String, tries : Int32) -> Bool {
  for i = 0; i < tries; i = i + 1 {
    let exists = @fs.exists(path)
    if exists {
      return true
    }
    @async.sleep(50)
  }
  false
}

///|
async fn main {
  let dir = "/tmp/mbw_agent_e2e"
  let _ = run("rm", ["-rf", dir], {})
  let _ = run("mkdir", ["-p", dir], {})
  let r = run(
    "ssh-keygen",
    ["-t", "ed25519", "-N", "", "-C", "mbw-e2e", "-f", dir + "/key", "-q"],
    {},
  )
  if r.exit_code != 0 {
    die("ssh-keygen failed: \{r.stderr_text()}")
  }
  // expected fingerprint from the public key file — computed by ssh-keygen
  let fp_raw = run("ssh-keygen", ["-lf", dir + "/key"], {})
  let fp_line = fp_raw.stdout_text()
  // "256 SHA256:xxx mbw-e2e (ED25519)" — take the second whitespace field
  let want_fp = nth_field(fp_line, 1)
  let socket = dir + "/agent.sock"
  // spawn the agent (orphan so it survives independently)
  let agent : @process.OrphanProcess = @process.spawn_orphan(
    AGENT_BIN,
    [
      "--ssh-socket",
      socket,
      "--control-socket",
      dir + "/control.sock",
      "--key",
      dir + "/key",
    ],
    stdout=@process.Inherit,
    stderr=@process.Inherit,
  ) catch {
    _ => {
      // spawn_orphan raises on failure; die() is Unit-typed so branch here
      println(
        "FAIL: failed to spawn \{AGENT_BIN} (built? moon build cmd/mbw-agent --target native)",
      )
      @env.exit(1)
    }
  }
  ignore(agent)
  if !wait_for_socket(socket, 40) {
    die("agent socket never appeared")
  }
  let env : Map[String, String] = { "SSH_AUTH_SOCK": socket }
  // ---- ssh-add -l ----
  let listing = run("ssh-add", ["-l"], env)
  if listing.exit_code != 0 {
    die("ssh-add -l failed: \{listing.stderr_text()}")
  }
  let out = listing.stdout_text()
  let got_fp = nth_field(out, 1)
  if got_fp != want_fp {
    die("fingerprint mismatch:\n  ssh-add: \{got_fp}\n  expect:  \{want_fp}")
  }
  if !out.contains("mbw-e2e") {
    die("ssh-add listing missing the comment: \{out}")
  }
  println("ssh-add -l: OK — fingerprint and comment match (\{got_fp})")
  // ---- ssh-add -T (sign + verify through the agent) ----
  let verify = run("ssh-add", ["-T", dir + "/key.pub"], env)
  if verify.exit_code != 0 {
    die("ssh-add -T failed: \{verify.stderr_text()}")
  }
  println(
    "ssh-add -T: OK — OpenSSH signed a challenge through mbw and verified it",
  )
  // ---- negative: dead agent ----
  let _ = run("pkill", ["-f", "mbw-agent.exe --ssh-socket \{socket}"], {})
  @async.sleep(100)
  let dead = run("ssh-add", ["-l"], env)
  if dead.exit_code == 0 {
    die("ssh-add -l succeeded against a dead agent?!")
  }
  println("negative: OK — ssh-add fails against a dead agent")
  let _ = run("rm", ["-rf", dir], {})
  println("agent_e2e: PASS — OpenSSH drives mbw's ssh-agent successfully")
}
