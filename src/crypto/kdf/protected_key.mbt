///|
/// Fingerprint the encrypted key without retaining the password-wrapped value.
pub fn protected_key_digest(key : String) -> Bytes {
  @sha2.hash(@utf8.encode(key))
}
