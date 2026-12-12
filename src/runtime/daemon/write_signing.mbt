///|
/// Retire before sending the request, since its outcome may be unknown. Keep
/// the rest of the raw snapshot intact, including fields we don't interpret.
fn retire_cached_item(
  rt : AgentRuntime,
  session : VaultSession,
  id : String,
) -> Bool {
  guard session.snapshot.raw is Object(fields) else { return false }
  let copy = fields.copy()
  for key in ["ciphers", "Ciphers"] {
    if fields.get(key) is Some(Array(items)) {
      copy[key] = Json::array(
        items.filter(item => {
          sel_field(item, "id") != Json::string(id) &&
          write_text(item, "Id") != Some(id)
        }),
      )
    }
  }
  let snapshot = full_sync(Json::object(copy)) catch { _ => return false }
  // The session is already synced. Only removing an SSH item affects signing.
  let ssh_keys = if session.snapshot.cipher_entries.any(c => {
      c.id == id && c.cipher_type == 5
    }) {
    let (remaining, _) = prepare_ssh_keys(
      snapshot,
      session.vault_keys,
      session.sealing_key,
    ) catch {
      _ => return false
    }
    remaining
  } else {
    session.ssh_keys
  }
  rt.active = Some({ ..session, snapshot, ssh_keys, })
  if rt.persist_active() {
    return true
  }
  // This step is synchronous and precedes submission. Nothing was sent, so
  // keep the fresh server snapshot rather than reporting a local deletion.
  rt.active = Some(session)
  false
}
