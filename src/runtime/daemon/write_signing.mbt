///|
async fn retire_signing_item(
  rt : AgentRuntime,
  session : VaultSession,
  id : String,
) -> Bool {
  fn without_item(snapshot : @api.SyncData) -> @api.SyncData {
    let raw : Json = match snapshot.raw {
      { "ciphers": Array(items), "folders": folders, .. } =>
        {
          "ciphers": Json::array(
            items.filter(item => sel_field(item, "id") != Json::string(id)),
          ),
          "folders": folders,
        }
      _ => Json::null()
    }
    {
      ..snapshot,
      raw,
      cipher_entries: snapshot.cipher_entries.filter(item => item.id != id),
    }
  }
  let snapshot = without_item(session.snapshot)
  let (ssh_keys, _) = prepare_ssh_keys(
    snapshot,
    session.vault_keys,
    session.sealing_key,
  ) catch {
    _ => return false
  }
  rt.active = Some({ ..session, snapshot, ssh_keys, })
  if rt.touchid_cache is Some(cache) {
    let pruned = { ..cache, snapshot: without_item(cache.snapshot), }
    rt.unlocking = true
    defer {
      rt.unlocking = false
    }
    guard rt.save_touchid(pruned, rt.last_sync.unwrap_or(now_ms())) else {
      return false
    }
    rt.touchid_cache = Some(pruned)
  }
  true
}
