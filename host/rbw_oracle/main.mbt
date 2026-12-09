///|
/// Internal runner for vault_cli_e2e.mbtx --rbw. Receives captured rbw JSON
/// over stdin and prints only a verdict. Never built into either product binary.
async fn compare() -> Bool {
  guard @env.args()[:] is [_, base, email] &&
    base.has_prefix("http://127.0.0.1:") &&
    @env.get_env_var("MBW_PASSWORD") is Some(password) else {
    return false
  }
  let raw = @json.parse(@utf8.decode(@stdio.stdin.read_all()))
  guard raw is Object(entry) &&
    entry.get("data") is Some(Object(data)) &&
    data.get("private_key") is Some(String(expected)) &&
    !expected.is_empty() else {
    return false
  }
  let endpoints : @api.Endpoints = {
    api: base + "/api",
    identity: base + "/identity",
  }
  let prelogin = @api.prelogin(endpoints, email)
  guard prelogin.kdf == 0 else { return false }
  let keys = @kdf.derive_keys(
    email,
    password,
    @kdf.Pbkdf2Sha256(prelogin.kdf_iterations),
  )
  let token = @api.login(
    endpoints,
    email,
    @base64.encode(keys.auth_hash),
    "mbw-fixture-oracle",
    None,
    None,
  )
  let sync = @api.sync(endpoints, token.access_token)
  let vault = @vault.unlock(
    { enc_key: keys.enc_key, mac_key: keys.mac_key, },
    sync.profile.key,
    sync.profile.private_key,
    sync.profile.organizations,
  )
  guard sync.cipher_entries.filter(item => item.cipher_type == 5)[:] is [item] &&
    item.ssh_private_key is Some(encrypted) else {
    return false
  }
  let cipher_key = @vault.keys_for_cipher(vault, item.organization_id, item.key)
  let actual = @encstring.EncString::parse(encrypted).decrypt_symmetric(
    cipher_key.enc_key,
    cipher_key.mac_key,
  )
  actual == @utf8.encode(expected)
}

///|
async fn main {
  // Do not let errors in fixture parsing/decryption print secret content.
  let matches = @async.with_timeout(20000, compare) catch { _ => false }
  if !matches {
    println("rbw bit-for-bit: FAIL (comparison unavailable or bytes differ)")
    @env.exit(1)
  }
  println("rbw bit-for-bit: PASS (same SSH private key bytes)")
}
