///| Verify loop (main package — needs module packages, which .mbtx

///| front-matter imports cannot resolve): generate fresh keys with

///| ssh-keygen, sign with mbw's own signing code, wrap in the SSHSIG

///| container (the format `ssh-keygen -Y verify` and git's SSH signing

///| use), and let OpenSSH verify it — plus the negative (tampered) case

///| for each key type. Fresh keys every run keep the ssh-keygen-output

///| parsing path exercised.

///|
/// Public entry point: nix develop -c moon run --target native host/sign_verify.mbtx
const MESSAGE : String = "mbw sign verify loop payload 2026-11-28\n"

///|
fn[T] die(msg : String) -> T {
  println("FAIL: \{msg}")
  @env.exit(1)
}

///| Build the SSHSIG armored file. OpenSSH sshsig.c sshsig_wrap_sign:

///|   "SSHSIG"(raw 6) u32(version=1) pubkey-blob string(ns) string(reserved="")

///|
///   string(hashalg) string(signature = string(algo) + key-specific sig)
fn sshsig_armor(
  pubblob : Bytes,
  ns : String,
  hashalg : String,
  sigblob : Bytes,
) -> String {
  let w = @wire.WireBuf::new()
  for i = 0; i < 6; i = i + 1 {
    w.write_byte(b"SSHSIG"[i])
  }
  w.write_u32(1U)
  w.write_string(pubblob)
  w.write_string(@utf8.encode(ns))
  w.write_string(b"")
  w.write_string(@utf8.encode(hashalg))
  w.write_string(sigblob)
  "-----BEGIN SSH SIGNATURE-----\n" +
  @base64.encode(w.bytes()) +
  "\n-----END SSH SIGNATURE-----\n"
}

///| The blob that is actually signed (sshsig_wrap_sign, tosign):

///|
///   "SSHSIG"(raw 6) string(ns) string("") string(hashalg) string(H)
fn sshsig_signed_blob(ns : String, hashalg : String, h : Bytes) -> Bytes {
  let w = @wire.WireBuf::new()
  for i = 0; i < 6; i = i + 1 {
    w.write_byte(b"SSHSIG"[i])
  }
  w.write_string(@utf8.encode(ns))
  w.write_string(b"")
  w.write_string(@utf8.encode(hashalg))
  w.write_string(h)
  w.bytes()
}

///|
async fn prepare_key(dir : String, keytype : String, bits : String) -> String {
  let _ = @process.run(
    "rm",
    ["-rf", dir],
    stdout=@process.Collect,
    stderr=@process.Collect,
  )
  let _ = @process.run(
    "mkdir",
    ["-p", dir],
    stdout=@process.Collect,
    stderr=@process.Collect,
  )
  // ssh-keygen args: RSA uses -b, Ed25519 doesn't
  let args : Array[String] = if keytype == "rsa" {
    [
      "-t",
      keytype,
      "-b",
      bits,
      "-N",
      "",
      "-C",
      "mbw-verify",
      "-f",
      dir + "/key",
      "-q",
    ]
  } else {
    ["-t", keytype, "-N", "", "-C", "mbw-verify", "-f", dir + "/key", "-q"]
  }
  let r = @process.run(
    "ssh-keygen",
    args,
    stdout=@process.Collect,
    stderr=@process.Collect,
  )
  if r.exit_code != 0 {
    die("ssh-keygen -t \{keytype} failed: \{r.stderr_text()}")
  }
  @fs.read_text(dir + "/key.pub")
}

///|
async fn verify_with_openssh(dir : String, expect_ok : Bool) -> Bool {
  let r = @process.run(
    "ssh-keygen",
    [
      "-Y",
      "verify",
      "-f",
      dir + "/allowed_signers",
      "-I",
      "mbw-verify",
      "-n",
      "file",
      "-s",
      dir + "/message.sig",
    ],
    stdin=@process.FromFile(dir + "/message.txt"),
    stdout=@process.Collect,
    stderr=@process.Collect,
  )
  let ok = r.exit_code == 0
  if ok != expect_ok {
    println("  ssh-keygen exit \{r.exit_code}: \{r.stderr_text()}")
  }
  ok == expect_ok
}

///|
/// Full case: write the signature, verify positive + negative.
async fn run_case(dir : String, pubblob : Bytes, sigblob : Bytes) -> Bool {
  let armor = sshsig_armor(pubblob, "file", "sha512", sigblob)
  @fs.write_text(dir + "/message.txt", MESSAGE)
  @fs.write_text(dir + "/message.sig", armor)
  let ok = verify_with_openssh(dir, true)
  @fs.write_text(dir + "/message.txt", MESSAGE + "tampered\n")
  let tamper_rejected = verify_with_openssh(dir, false)
  ok && tamper_rejected
}

///|
async fn main {
  @async.with_timeout(60_000, verify_signatures)
}

///|
async fn verify_signatures() -> Unit {
  let mut failures = 0

  // ---- ed25519 ----
  let ed_dir = "/tmp/mbw_sv_ed25519"
  let ed_pub = prepare_key(ed_dir, "ed25519", "")
  let ed_priv_text = @fs.read_text(ed_dir + "/key")
  let ed_priv = @keys.parse_openssh_private(ed_priv_text) catch {
    _ => die("ed25519: failed to parse ssh-keygen private key")
  }
  match ed_priv {
    @keys.Ed25519(seed, _a) => {
      let pubblob = ed_priv.public().to_blob()
      let h = @sha2.hash(@utf8.encode(MESSAGE), kind=@sha2.Kind::Sha512)
      let signed = sshsig_signed_blob("file", "sha512", h)
      ignore(h)
      let sigblob = @keys.sign_ed25519(seed, signed) catch {
        _ => die("ed25519 signing failed")
      }
      @fs.write_text(ed_dir + "/allowed_signers", "mbw-verify \{ed_pub}")
      if run_case(ed_dir, pubblob, sigblob) {
        println(
          "ed25519: OK — OpenSSH verified mbw's SSHSIG (and rejected a tamper)",
        )
      } else {
        failures = failures + 1
        println("ed25519: FAILED")
      }
    }
    _ => die("ed25519: unexpected key type")
  }

  // ---- rsa (rsa-sha2-512) ----
  let rsa_dir = "/tmp/mbw_sv_rsa"
  let rsa_pub = prepare_key(rsa_dir, "rsa", "2048")
  let rsa_priv_text = @fs.read_text(rsa_dir + "/key")
  let rsa_priv = @keys.parse_openssh_private(rsa_priv_text) catch {
    _ => die("rsa: failed to parse ssh-keygen private key")
  }
  match rsa_priv {
    @keys.Rsa(n, e, d, _p, _q) => {
      let pubblob = rsa_priv.public().to_blob()
      let h = @sha2.hash(@utf8.encode(MESSAGE), kind=@sha2.Kind::Sha512)
      let signed = sshsig_signed_blob("file", "sha512", h)
      ignore(h)
      let sigblob = @keys.sign_rsa(n, e, d, signed, @keys.FLAG_RSA_SHA2_512) catch {
        _ => die("rsa signing failed")
      }
      @fs.write_text(rsa_dir + "/allowed_signers", "mbw-verify \{rsa_pub}")
      if run_case(rsa_dir, pubblob, sigblob) {
        println(
          "rsa-sha2-512: OK — OpenSSH verified mbw's SSHSIG (and rejected a tamper)",
        )
      } else {
        failures = failures + 1
        println("rsa-sha2-512: FAILED")
      }
    }
    _ => die("rsa: unexpected key type")
  }

  if failures > 0 {
    die("\{failures} case(s) failed")
  }
  println("sign_verify: PASS — mbw signing verified by OpenSSH itself")
}
