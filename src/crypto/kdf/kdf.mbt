///| Bitwarden account key derivation. Mirrors rbw `src/identity.rs`

///| (`Identity::new`) — rbw is this project's bit-for-bit oracle.

///|

///| Composition (all constants and semantics match rbw exactly):

///|

///|   master_key = KDF(password, salt)    // PBKDF2: salt = email (lowercased, trimmed)

///|                                       // Argon2id: salt = SHA256(email)

///|   auth_hash  = PBKDF2(master_key, password, 1)

///|   enc_key    = HKDF-Expand(master_key, "enc")

///|   mac_key    = HKDF-Expand(master_key, "mac")

///|
/// KDF parameters as reported by the prelogin endpoint.
pub(all) enum Kdf {
  /// Bitwarden KDF type 0: PBKDF2-HMAC-SHA256(iterations).
  Pbkdf2Sha256(Int32)
  /// Bitwarden KDF type 1: Argon2id(memory_mib, iterations, parallelism).
  ///| `memory_mib` is in MiB exactly as the API reports it (prelogin
  ///| `kdfMemory`); rbw passes `memory * 1024` KiB to the Argon2
  ///| implementation, and so do we.
  Argon2id(Int32, Int32, Int32)
}

///| Key material produced by an unlock. In-memory only; never logged, never

///|
/// written to disk (AGENTS.md §5, invariant 3/4).
pub(all) struct AccountKeys {
  /// 32-byte raw KDF output. Feeds the auth hash and the enc/mac split.
  master_key : Bytes
  /// 32-byte PBKDF2(master_key, password, 1) — the login hash, base64'd
  ///| for the token endpoint.
  auth_hash : Bytes
  /// 32-byte HKDF-Expand(master_key, "enc").
  enc_key : Bytes
  /// 32-byte HKDF-Expand(master_key, "mac").
  mac_key : Bytes
}

///|
/// Invalid KDF parameters (defensive: they come from the server).
pub suberror KdfError {
  /// Bitwarden rejects iteration count 0 upstream; rbw refuses it too.
  ZeroIterations
  /// Argon2id memory/parallelism below the RFC 9106 floor (m_KiB >= 8 * p).
  Argon2ParamsTooSmall
  /// M2: KDF parameters exceed sane upper bounds (DoS protection).
  Argon2ParamsTooLarge(String)
  /// M2: PBKDF2 iterations exceed the sane upper bound.
  Pbkdf2TooManyIterations(String)
}

///| The KDF salt: Bitwarden uses the lowercased, trimmed account email

///| (rbw: `email.trim().to_lowercase()`). ASCII treatment: account emails

///| are ASCII on bitwarden.com and Vaultwarden, so ASCII-only casing is

///| exact for them; a non-ASCII email would deviate from rbw's Unicode

///|
/// lowercase and is out of scope.
fn email_salt(email : String) -> Bytes {
  let raw = @utf8.encode(email)
  let mut start : Int32 = 0
  let mut end : Int32 = raw.length()
  fn is_ws(b : Byte) -> Bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == b'\n'
  }
  while start < end && is_ws(raw[start]) {
    start = start + 1
  }
  while end > start && is_ws(raw[end - 1]) {
    end = end - 1
  }
  let out : Array[Byte] = []
  for i = start; i < end; i = i + 1 {
    let b = raw[i]
    if b >= b'A' && b <= b'Z' {
      out.push(b + b'\x20')
    } else {
      out.push(b)
    }
  }
  Bytes::from_array(out)
}

///| Translate prelogin Argon2id parameters (MiB) into mooncrypt's Argon2

///| `Params` (KiB). Exposed so the MiB→KiB conversion is directly testable —

///|
/// a unit mix-up here would silently derive wrong keys.
pub fn argon2_params(
  memory_mib : Int32,
  iterations : Int32,
  parallelism : Int32,
) -> @argon2.Params {
  { memory: memory_mib * 1024, passes: iterations, lanes: parallelism, }
}

///| Derive the account keys from email, master password and prelogin KDF

///|
/// parameters. See the module doc for the exact composition.
pub fn derive_keys(
  email : String,
  password : String,
  kdf : Kdf,
) -> AccountKeys raise KdfError {
  let sha256 = fn() -> &@spec.Hash {
    @sha2.Hasher::new(kind=@sha2.Kind::Sha256)
  }
  let pw = @utf8.encode(password)
  let salt = email_salt(email)
  let master_key : Bytes = match kdf {
    Pbkdf2Sha256(iterations) => {
      if iterations < 1 {
        raise ZeroIterations
      }
      // M2: upper bound — Bitwarden defaults 600k, max recommended ~2M
      if iterations > 10_000_000 {
        raise Pbkdf2TooManyIterations(
          "iterations: \{iterations} (max 10000000)",
        )
      }
      @pbkdf2.key(pw, salt, sha256, rounds=iterations, len=32)
    }
    Argon2id(memory_mib, iterations, parallelism) => {
      // K-1 fix: iterations must be >= 1 (prevents abort — mooncrypt's
      // Params::new guards passes >= 1 with abort, not raise)
      if iterations < 1 {
        raise ZeroIterations
      }
      if memory_mib < 1 ||
        parallelism < 1 ||
        memory_mib * 1024 < 8 * parallelism {
        raise Argon2ParamsTooSmall
      }
      // M2 fix: upper bounds (DoS protection from malicious servers)
      if memory_mib > 2048 {
        raise Argon2ParamsTooLarge("memory: \{memory_mib} MiB (max 2048)")
      }
      if iterations > 10_000_000 {
        raise Argon2ParamsTooLarge("iterations: \{iterations} (max 10000000)")
      }
      if parallelism > 64 {
        raise Argon2ParamsTooLarge("parallelism: \{parallelism} (max 64)")
      }
      // rbw: salt = SHA256(lowercased email)
      let argon_salt = @sha2.hash(salt, kind=@sha2.Kind::Sha256)
      @argon2.key(
        pw,
        argon_salt,
        kind=@argon2.Kind::Argon2id,
        params=argon2_params(memory_mib, iterations, parallelism),
        len=32,
      )
    }
  }
  // rbw: hash = PBKDF2(enc_key, password, 1) — the master password hash.
  let auth_hash = @pbkdf2.key(master_key, pw, sha256, rounds=1, len=32)
  // rbw: HKDF::from_prk(master key), expand "enc" and "mac".
  let prk = @hkdf.Prk::new(master_key, sha256)
  let enc_key = @hkdf.expand(prk, info=b"enc", len=32)
  let mac_key = @hkdf.expand(prk, info=b"mac", len=32)
  { master_key, auth_hash, enc_key, mac_key, }
}

///|
test "email_salt: trim + lowercase (Python oracle)" {
  let salt = email_salt("  User@Example.com \t")
  // Python: "  User@Example.com \t".strip().lower().encode().hex()
  assert_eq(@hex.encode(salt), "75736572406578616d706c652e636f6d")
}

///|
test "argon2 salt: SHA256 of lowercased email (Python oracle)" {
  // rbw hashes the lowercased email with SHA256 to get the Argon2id salt.
  let salt = @sha2.hash(
    email_salt("  Fixture@Example.COM "),
    kind=@sha2.Kind::Sha256,
  )
  // Python: hashlib.sha256(b"fixture@example.com").hexdigest()
  assert_eq(
    @hex.encode(salt),
    "cf433b35f6f1e6d019b6f6ede66e64d47c54059d5aef3b6eb2564351840aae14",
  )
}
