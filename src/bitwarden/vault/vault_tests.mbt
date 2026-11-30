///| Vault key-hierarchy tests. Self-generated fixtures: encryption with our

///| own encrypt_symmetric (roundtrip), the RSA fixture key from

///|
/// src/crypto/encstring/encstring_tests.mbt (openssl-generated PKCS#8).
fn unhex(s : String) -> Bytes {
  @hex.decode(s) catch {
    _ => abort("malformed fixture hex")
  }
}

///|
/// Fixed key material: SHA256 of a label, as in the crypto fixture tests.
fn sha256_of(label : String) -> Bytes {
  @sha2.hash(@utf8.encode(label), kind=@sha2.Kind::Sha256)
}

///| The openssl-generated 2048-bit RSA PKCS#8 fixture (see

///| src/crypto/encstring/encstring_tests.mbt; regenerated with

///|
/// `openssl pkcs8 -topk8 -nocrypt`).
const RSA_PKCS8_DER : String = "308204be020100300d06092a864886f70d0101010500048204a8308204a402010002820101008de678f2ff9488587d729c2665f93d1d92eb415115b028adb5eef747a4bfd45c39077c5d8c23922a2d3ff4b3bc8c7ce402619f26f50156ab4397a58597997190434d09239c1fec3db436baf0b47414a03048fb54af7dcad6c68af3635faef5344f20e0c8956f279f0bf7f2793b8e770d1d3890bfb625420cadcaf1f6755df3fe365f2e5f494614529c60a4eaced9da7e3911195ace936e7f745c36dbea5365f8843e977361b373d9498c359ade28c67ebeeca8e755497dd836bd0ca8c25b40d46d9bd2177143f79ecc0cc884552ac91bcf091c6c504152ce6a36a7a98e0f7df3c09d5cf18a3a7f8cac75f2d304a239c94b11aadfc1bc63fb747e61b27d4ca54f02030100010282010044264342593309c48e03243160da31dae93ba933fb198e7fd717bc9520efac5ada5cd902c89230d9a6bfc79326e3c5fb6f9558ed49cfe9c2f90474cf533eb386d87bbffee53583ad22c70243263775cc754427c8c53bc1d622a68b3bd7b15c3c52207534806850fc16b06f38803cecba54a55d0765c041177bc4332eedb140c3c85fee49a89777b8e31b10dd64ca9354058bb66d057016d3efb73620927ac29679a4edb4888629fc1266c30e4d66469d1c2affa89df936868a6d25cb11e8eb523b538108417be71d7e41f79def48c26fe87f73f16b0dccb586b9c58cc6fec87ac0d0602a95ea11c464b88534b4f855c68253eb76896d7eb10453f23ae8dd87f102818100bf3239d9a3106da4436cef4f05dfdb0bda53da543920d041ad3345534e2aec47f336565bfa52bc6a284a3e7e34ae1a87ccd948da9ba3c433700476aded91b2b40a35509d2836f7e86df9afe1c2093bc5fcfe1fd9e99535a9dfdb3de0ba55634af2972b25af599f21471613e64c421a7f72da135d2eb6313f00c5a60ef77497b902818100bdfeec325f384abac8eefe044d744a8ff5e6c0597d3162c2e2aa80982e3b6292939f9f73aaedb0763a2e0d07f359bb2ff24f8811c1303de10db654c39d9e488d460435d2876aacc9eacfd782eb9184efa3ff1fdd29e5c1e844a4987d88085a22f34c77b41acd4b3d870e46d802d421ac3dfab0ba673373a0f1d08b0aea11994702818075617588bb06bbf96bf7b617f2c85327bcbb5c3ff6eec14c80f4082cb3c1c05c0fe21d34ccc2fcafc3da88f15c9042f37a7d2fb01e7b755a0afc828c175d2ab443cc2598c676b0ce7eae1b1fe3cb5d6a18ff3f38bea1ff57327adc4b5aba4f8254db1fff3bdf2ec5f46986800df34b675170b710af3be592037c548dbdb853e902818100a75fd9a80e6642bf05a034ba899936ce57ac2e2b27b4c7f233484cfcc34da16acb0dc5a45a22066040a4acea22211c5c02b4b9841a926b10c5c9a826a3c5fad829a42fde05599e5a4ab74a7d95149eed95a57ce692b04b0058e83f45e6fea49941884db3a620d075a572984a5743955e6d435948fcfd4091ba3523283c47c0a502818100a48d5721fb217110e3b5fe596c34ad4b68595a52ecbc0a6b0895ae47b711433944e3ec856c78e41b28cfb706fbf781c1d156eb7b0b10cb8902f9110d08aa1cac8ba1b99a142a2b049134b2e64ad66363efcb8a475ec7a33a16d0f04423001c3247bd07a8f99906e7056907a21c3dd2683e600450788666ec32ff20d4dc2f2243"

///|
/// Build the full fixture set with our own encrypt side.
fn fixture() -> (KeySet, KeySet, Bytes, Bytes, String, String, String) raise {
  // (stretched, user_key, org_key_64, item_key_64,
  //  protected_key, protected_private_key, protected_org_key)
  let stretched = { enc_key: sha256_of("enc"), mac_key: sha256_of("mac"), }
  let user_64 = sha256_of("user-enc") + sha256_of("user-mac")
  let user_key = {
    enc_key: sha256_of("user-enc"),
    mac_key: sha256_of("user-mac"),
  }
  let org_64 = sha256_of("org-enc") + sha256_of("org-mac")
  let item_64 = sha256_of("item-enc") + sha256_of("item-mac")
  let der = unhex(RSA_PKCS8_DER)
  // rbw stores the private key PKCS#7-padded
  let padded = @mode.pad(16, der)
  let guard_key = encrypt(
    user_64, stretched, "000102030405060708090a0b0c0d0e0f",
  )
  let guard_private_key = encrypt(
    padded, user_key, "101112131415161718191a1b1c1d1e1f",
  )
  // org key: RSA-OAEP-SHA1 with the fixture public key (fixed 20-byte seed)
  let inner = @key.parse_pkcs8(der)
  let rsa = @key.parse_rsa_private(inner)
  let pk = @rsa.PublicKey::new(
    rsa.modulus.to_octets(),
    rsa.public_exponent.to_octets(),
  )
  let ct = pk.encrypt(
    org_64,
    seed=unhex("000102030405060708090a0b0c0d0e0f10111213"),
    digest=@rsa.Digest::Sha1,
  )
  let guard_org_key = "4." + @base64.encode(ct)
  ignore(item_64)
  (
    stretched, user_key, org_64, item_64, guard_key, guard_private_key, guard_org_key,
  )
}

///|
/// Helper: encrypt a blob into a serialized type 2 EncString.
fn encrypt(plaintext : Bytes, keys : KeySet, iv_hex : String) -> String raise {
  let cs = @encstring.encrypt_symmetric(
    keys.enc_key,
    keys.mac_key,
    unhex(iv_hex),
    plaintext,
  )
  cs.serialize()
}

///|
test "unlock: full hierarchy roundtrip" {
  let (
    stretched,
    user_key,
    org_64,
    item_64,
    guard_key,
    guard_private_key,
    guard_org_key,
  ) = fixture()
  let vault = unlock(stretched, guard_key, guard_private_key, [
    ("org-1", guard_org_key),
  ])
  // user key
  assert_eq(@hex.encode(vault.user_key.enc_key), @hex.encode(user_key.enc_key))
  assert_eq(@hex.encode(vault.user_key.mac_key), @hex.encode(user_key.mac_key))
  // private key stays padded, exactly as rbw keeps it
  let padded = @mode.pad(16, unhex(RSA_PKCS8_DER))
  assert_eq(@hex.encode(vault.private_key), @hex.encode(padded))
  // org key
  let org = vault.org_keys.get("org-1")
  assert_eq(org is Some(_), true)
  match org {
    Some(k) =>
      assert_eq(@hex.encode(k.enc_key + k.mac_key), @hex.encode(org_64))
    None => fail("org key missing")
  }
  // item key unwrap (user-encrypted)
  let protected_item = encrypt(
    item_64, user_key, "202122232425262728292a2b2c2d2e2f",
  )
  let item = unwrap_item_key(user_key, protected_item)
  assert_eq(@hex.encode(item.enc_key + item.mac_key), @hex.encode(item_64))
}

///|
test "keys_for_cipher: item key / user key / org key selection" {
  let (
    stretched,
    user_key,
    _org_64,
    item_64,
    guard_key,
    guard_private_key,
    guard_org_key,
  ) = fixture()
  let vault = unlock(stretched, guard_key, guard_private_key, [
    ("org-1", guard_org_key),
  ])
  // no item key, no org: user key
  match keys_for_cipher(vault, None, None) {
    k => assert_eq(@hex.encode(k.enc_key), @hex.encode(user_key.enc_key))
  }
  // item key protected with the user key: item key wins
  let protected_item = encrypt(
    item_64, user_key, "202122232425262728292a2b2c2d2e2f",
  )
  match keys_for_cipher(vault, None, Some(protected_item)) {
    k => assert_eq(@hex.encode(k.enc_key), @hex.encode(item_64[:32]))
  }
  // org cipher, no item key: org key
  let org_key = {
    enc_key: sha256_of("org-enc"),
    mac_key: sha256_of("org-mac"),
  }
  match keys_for_cipher(vault, Some("org-1"), None) {
    k => assert_eq(@hex.encode(k.enc_key), @hex.encode(org_key.enc_key))
  }
  // unknown org: Malformed
  let outcome : String = try {
    let _ = keys_for_cipher(vault, Some("org-x"), None)
    "ok"
  } catch {
    _ => "malformed"
  }
  assert_eq(outcome, "malformed")
}

///|
test "unlock with wrong master password: IncorrectPassword" {
  let (
    _stretched,
    _user_key,
    _org_64,
    _item_64,
    guard_key,
    guard_private_key,
    _guard_org_key,
  ) = fixture()
  let wrong = {
    enc_key: sha256_of("wrong-enc"),
    mac_key: sha256_of("wrong-mac"),
  }
  let outcome : String = try {
    let _ = unlock(wrong, guard_key, guard_private_key, [])
    "ok"
  } catch {
    IncorrectPassword => "incorrect-password"
    _ => "other"
  }
  assert_eq(outcome, "incorrect-password")
}

///|
test "user key material of the wrong size is rejected" {
  let stretched = { enc_key: sha256_of("enc"), mac_key: sha256_of("mac"), }
  // encrypt a 10-byte blob as if it were the user key
  let guard_blob = encrypt(
    unhex("00010203040506070809"),
    stretched,
    "000102030405060708090a0b0c0d0e0f",
  )
  let outcome : String = try {
    let _ = unwrap_user_key(stretched, guard_blob)
    "ok"
  } catch {
    Malformed(_) => "malformed"
    _ => "other"
  }
  assert_eq(outcome, "malformed")
}
