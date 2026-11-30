///| The ssh-agent request dispatcher: connects the protocol codec

///| (ssh/msg) with key material and signing (ssh/keys).

///| Pure functions — the transport lives in ssh/uds, the daemon policy in

///| runtime (audit/approval wiring lands there).

///|
/// One loaded key: the private key plus the comment served with it.
pub(all) struct AgentKeyEntry {
  key : @keys.SshPrivateKey
  comment : String
}

///|
pub suberror AgentError {
  /// No loaded key matches the requested public key blob.
  KeyNotFound
  /// The key type or flags are unsupported (e.g. RSA without a SHA2 flag).
  Unsupported(String)
  /// The key could not be parsed.
  BadKey(String)
}

///|
/// The keys this agent serves.
pub(all) struct AgentKeyStore {
  entries : Array[AgentKeyEntry]
}

///|
pub fn AgentKeyStore::new() -> AgentKeyStore {
  { entries: [], }
}

///|
/// Load an OpenSSH private key (text) with a comment.
pub fn AgentKeyStore::add_openssh(
  self : AgentKeyStore,
  text : String,
  comment : String,
) -> Unit raise AgentError {
  let key = @keys.parse_openssh_private(text) catch {
    e => {
      let what : String = match e {
        @keys.Unexpected(m) => "unexpected: \{m}"
        @keys.Malformed(m) => "malformed: \{m}"
        @keys.UnknownKey(k) => "unknown key type: \{k}"
        @keys.Truncated => "truncated"
      }
      raise BadKey(what)
    }
  }
  self.entries.push({ key, comment, })
}

///|
/// Identities for SSH_AGENT_IDENTITIES_ANSWER: (blob, comment) pairs.
pub fn AgentKeyStore::identities(
  self : AgentKeyStore,
) -> Array[(Bytes, String)] {
  let out : Array[(Bytes, String)] = []
  for entry in self.entries {
    out.push((entry.key.public().to_blob(), entry.comment))
  }
  out
}

///| Sign `data` with the key whose public blob is `key_blob`, honoring the

///|
/// agent flags (RSA SHA2 selection). Returns the SSH signature blob.
pub fn AgentKeyStore::sign(
  self : AgentKeyStore,
  key_blob : Bytes,
  data : Bytes,
  flags : UInt32,
) -> Bytes raise AgentError {
  for entry in self.entries {
    if entry.key.public().to_blob() == key_blob {
      return match entry.key {
        @keys.Ed25519(seed, _a) =>
          @keys.sign_ed25519(seed, data) catch {
            e => raise map_sign(e)
          }
        @keys.Rsa(n, e, d, _p, _q) =>
          @keys.sign_rsa(n, e, d, data, flags) catch {
            e => raise map_sign(e)
          }
      }
    }
  }
  raise KeyNotFound
}

///|
fn map_sign(e : @keys.SignError) -> AgentError {
  match e {
    @keys.Unsupported(m) => Unsupported(m)
  }
}

///| Handle one request body; always produces a complete response frame.

///| Any failure maps to SSH_AGENT_FAILURE (never a crash, never a hang —

///|
/// the agent serves other clients afterwards).
pub fn handle_request(
  store : AgentKeyStore,
  body : Bytes,
) -> @msg.AgentResponse {
  let req : @msg.AgentRequest? = Some(@msg.parse_request(body)) catch {
    _ => None
  }
  match req {
    Some(@msg.RequestIdentities) => @msg.IdentitiesAnswer(store.identities())
    Some(@msg.SignRequest(key_blob, data, flags)) => {
      let signature = store.sign(key_blob, data, flags) catch { _ => b"" }
      if signature.length() == 0 {
        @msg.Failure
      } else {
        @msg.SignResponse(signature)
      }
    }
    None => @msg.Failure
  }
}

///| H2 fix: policy-aware request handling. The daemon passes its policy

///|
/// and audit log; SignRequest is checked before signing.
pub fn handle_request_with_policy(
  store : AgentKeyStore,
  policy : @policy.Policy,
  audit : @policy.AuditLog,
  body : Bytes,
) -> @msg.AgentResponse {
  let req : @msg.AgentRequest? = Some(@msg.parse_request(body)) catch {
    _ => None
  }
  match req {
    Some(@msg.RequestIdentities) => @msg.IdentitiesAnswer(store.identities())
    Some(@msg.SignRequest(key_blob, data, flags)) => {
      // H2: check the policy before signing
      // Find the matching key's fingerprint for the policy check
      let fingerprint : String = find_fingerprint(store, key_blob)
      let decision = policy.check(fingerprint, @policy.Sign)
      match decision {
        @policy.AutoApprove => {
          let signature = store.sign(key_blob, data, flags) catch { _ => b"" }
          if signature.length() == 0 {
            let _ = audit.record(fingerprint, "sign", "auto", "denied")
            @msg.Failure
          } else {
            let _ = audit.record(fingerprint, "sign", "auto", "ok")
            @msg.SignResponse(signature)
          }
        }
        @policy.RequireApproval(request_id) => {
          // Not yet wired to the approval queue — deny for now
          // (fail-safe: without an approval mechanism, we refuse)
          let _ = audit.record(
            fingerprint,
            "sign",
            "pending:\{request_id}",
            "denied",
          )
          @msg.Failure
        }
      }
    }
    None => @msg.Failure
  }
}

///|
/// Find the fingerprint of the key matching `key_blob`, or "-" if not found.
fn find_fingerprint(store : AgentKeyStore, key_blob : Bytes) -> String {
  for entry in store.entries {
    if entry.key.public().to_blob() == key_blob {
      return entry.key.public().fingerprint()
    }
  }
  "-"
}
