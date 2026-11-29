///| mbw — CLI entry point (P1.10).
///| Subcommands: unlock, lock, status, list-keys, serve, preflight.
///| Wiring only — logic lives in the library packages.

fn usage() -> Unit {
  println("mbw — Bitwarden headless SSH agent")
  println("")
  println("usage: mbw <command> [options]")
  println("")
  println("commands:")
  println("  unlock      unlock the vault (password via MBW_PASSWORD or --passwordfile)")
  println("  lock        lock the vault")
  println("  status      show lock status and key count")
  println("  list-keys   list SSH key fingerprints")
  println("  serve       start the ssh-agent daemon")
  println("  preflight   check that unlock is ready (exit 0 = ready)")
  println("  version     show version")
}

fn version() -> Unit {
  println("mbw 0.1.0 (pre-alpha)")
}

fn main {
  let all_args = @env.args()
  // args[0] is the program path — skip it
  let args : Array[String] = []
  for i = 1; i < all_args.length(); i = i + 1 {
    args.push(all_args[i])
  }
  if args.length() < 1 {
    usage()
    return
  }
  let cmd = args[0]
  match cmd {
    "version" | "--version" | "-v" => version()
    "help" | "--help" | "-h" => usage()
    "unlock" => {
      println("unlock: not yet wired (use mbw-agent for now)")
    }
    "lock" => {
      println("lock: not yet wired (use mbw-agent for now)")
    }
    "status" => {
      println("status: not yet wired")
    }
    "list-keys" => {
      println("list-keys: not yet wired (use mbw-agent --key <file>)")
    }
    "serve" => {
      println("serve: use mbw-agent --socket <path> --key <file>")
    }
    "preflight" => {
      println("preflight: not yet wired")
    }
    _ => {
      println("unknown command: \{cmd}")
      usage()
    }
  }
}
