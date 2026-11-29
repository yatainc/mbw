///| Black-box tests for `@encstring`.

///| Oracles: openssl CLI (AES-256-CBC ciphertexts), Python hmac (MACs),

///| openssl pkeyutl OAEP-SHA1 (RSA), rbw's pkcs7 unpad table.

///|
/// Fixture keys (SHA256(b"enc") / SHA256(b"mac") — arbitrary but fixed).
const FIXTURE_ENC_KEY : String = "5fb2ab76ed9bda034b192c48c7069359252fccda168d925acc0ae7d316c0b53e"

///|
const FIXTURE_MAC_KEY : String = "348a629f5ceed032c3e8706ec47d9bfafb00fb4250b018dd965435ca50cb836e"

///|
const FIXTURE_IV : String = "000102030405060708090a0b0c0d0e0f"

///|
/// openssl: echo -n "mbw encstring fixture plaintext" | openssl enc -aes-256-cbc -K ... -iv ...
const FIXTURE_CT : String = "569c028d36de62079b03ebe9636cfe5ec5076c13f61dcc1e4966c7a27ac60dac"

///|
/// Python: hmac.new(mac_key, iv + ct, sha256)
const FIXTURE_MAC : String = "8531d8d04809b5876cb7c8c811dd8bf8260e9fd95b00522297f1b3ed97b9d4c0"

///|
/// openssl: printf '' | openssl enc -aes-256-cbc -K ... -iv ...
const FIXTURE_EMPTY_CT : String = "55e3642f15f69f178cf1bd8ea2e879d1"

///|
const FIXTURE_PT : String = "mbw encstring fixture plaintext"

///|
fn fixture_string() -> String {
  let iv = unhex(FIXTURE_IV)
  let ct = unhex(FIXTURE_CT)
  let mac = unhex(FIXTURE_MAC)
  "2." +
  @base64.encode(iv) +
  "|" +
  @base64.encode(ct) +
  "|" +
  @base64.encode(mac)
}

///|
test "decrypt: openssl CLI + Python hmac fixture" {
  let plain = EncString::parse(fixture_string()).decrypt_symmetric(
    @hex.decode(FIXTURE_ENC_KEY),
    @hex.decode(FIXTURE_MAC_KEY),
  )
  assert_eq(@hex.encode(plain), @hex.encode(@utf8.encode(FIXTURE_PT)))
}

///|
test "encrypt: matches openssl ciphertext byte for byte" {
  let s = encrypt_symmetric(
    @hex.decode(FIXTURE_ENC_KEY),
    @hex.decode(FIXTURE_MAC_KEY),
    @hex.decode(FIXTURE_IV),
    @utf8.encode(FIXTURE_PT),
  )
  match s {
    Symmetric(parts) => {
      assert_eq(@hex.encode(parts.iv), FIXTURE_IV)
      assert_eq(@hex.encode(parts.ciphertext), FIXTURE_CT)
      assert_eq(@hex.encode(parts.mac.unwrap()), FIXTURE_MAC)
    }
    _ => fail("expected Symmetric")
  }
}

///|
test "encrypt: empty plaintext matches openssl (full padding block)" {
  let s = encrypt_symmetric(
    @hex.decode(FIXTURE_ENC_KEY),
    @hex.decode(FIXTURE_MAC_KEY),
    @hex.decode(FIXTURE_IV),
    b"",
  )
  match s {
    Symmetric(parts) =>
      assert_eq(@hex.encode(parts.ciphertext), FIXTURE_EMPTY_CT)
    _ => fail("expected Symmetric")
  }
}

///|
test "roundtrip across padding boundaries" {
  let lengths = [0, 1, 15, 16, 17, 31, 32, 100]
  for len in lengths {
    let plain : Array[Byte] = []
    for i = 0; i < len; i = i + 1 {
      plain.push((i * 7 % 251).to_byte())
    }
    let plaintext = Bytes::from_array(plain)
    let s = encrypt_symmetric(
      @hex.decode(FIXTURE_ENC_KEY),
      @hex.decode(FIXTURE_MAC_KEY),
      @hex.decode(FIXTURE_IV),
      plaintext,
    )
    let back = s.decrypt_symmetric(
      @hex.decode(FIXTURE_ENC_KEY),
      @hex.decode(FIXTURE_MAC_KEY),
    )
    assert_eq(@hex.encode(back), @hex.encode(plaintext))
    // serialize -> parse -> serialize is the identity
    let wire = s.serialize()
    assert_eq(EncString::parse(wire).serialize(), wire)
  }
}

///|
test "mac mismatch is rejected before decryption" {
  let iv = @hex.decode(FIXTURE_IV)
  let ct = @hex.decode(FIXTURE_CT)
  let bad_mac = @hex.decode(
    "8531d8d04809b5876cb7c8c811dd8bf8260e9fd95b00522297f1b3ed97b9d4c1",
  )
  let outcome : String = try {
    let _ = (Symmetric({ iv, ciphertext: ct, mac: Some(bad_mac), }) : EncString).decrypt_symmetric(
      @hex.decode(FIXTURE_ENC_KEY),
      @hex.decode(FIXTURE_MAC_KEY),
    )
    "ok"
  } catch {
    e =>
      match e {
        InvalidMac => "invalid-mac"
        _ => "other-error"
      }
  }
  assert_eq(outcome, "invalid-mac")
}

///|
test "tampered ciphertext is rejected via mac" {
  let iv = unhex(FIXTURE_IV)
  // FIXTURE_CT with the 4th byte zeroed
  let ct = unhex(
    "569c020036de62079b03ebe9636cfe5ec5076c13f61dcc1e4966c7a27ac60dac",
  )
  let mac = unhex(FIXTURE_MAC)
  let outcome : String = try {
    let _ = (Symmetric({ iv, ciphertext: ct, mac: Some(mac), }) : EncString).decrypt_symmetric(
      @hex.decode(FIXTURE_ENC_KEY),
      @hex.decode(FIXTURE_MAC_KEY),
    )
    "ok"
  } catch {
    e =>
      match e {
        InvalidMac => "invalid-mac"
        _ => "other-error"
      }
  }
  assert_eq(outcome, "invalid-mac")
}

///|
test "type 2 without mac decrypts without verification" {
  let wire = "2." +
    @base64.encode(@hex.decode(FIXTURE_IV)) +
    "|" +
    @base64.encode(@hex.decode(FIXTURE_CT))
  let plain = EncString::parse(wire).decrypt_symmetric(
    @hex.decode(FIXTURE_ENC_KEY),
    @hex.decode(FIXTURE_MAC_KEY),
  )
  assert_eq(@hex.encode(plain), @hex.encode(@utf8.encode(FIXTURE_PT)))
}

///|
test "parse errors" {
  let outcome : String = try {
    let _ = EncString::parse("no-dot-here")
    "ok"
  } catch {
    e =>
      match e {
        Malformed(_) => "malformed"
        TooOld(t) => "too-old-\{t}"
        Unimplemented(t) => "unimplemented-\{t}"
        _ => "other"
      }
  }
  assert_eq(outcome, "malformed")
  // two-char type
  assert_eq(
    try {
      let _ = EncString::parse("22.aGk=")
      "ok"
    } catch {
      _ => "malformed"
    },
    "malformed",
  )
  // legacy types
  assert_eq(
    try {
      let _ = EncString::parse("0.aGk=")
      "ok"
    } catch {
      e =>
        match e {
          TooOld(0) => "too-old-0"
          _ => "other"
        }
    },
    "too-old-0",
  )
  assert_eq(
    try {
      let _ = EncString::parse("9.aGk=")
      "ok"
    } catch {
      e =>
        match e {
          Unimplemented(9) => "unimplemented-9"
          _ => "other"
        }
    },
    "unimplemented-9",
  )
  // wrong part count for type 2
  assert_eq(
    try {
      let _ = EncString::parse("2.aGk=")
      "ok"
    } catch {
      _ => "malformed"
    },
    "malformed",
  )
  assert_eq(
    try {
      let _ = EncString::parse("2.aGk=|aGk=|aGk=|aGk=")
      "ok"
    } catch {
      _ => "malformed"
    },
    "malformed",
  )
  // bad base64
  assert_eq(
    try {
      let _ = EncString::parse("2.!!!|???")
      "ok"
    } catch {
      _ => "malformed"
    },
    "malformed",
  )
}

///|
test "type 6: first part taken, trailing hmac ignored (rbw behavior)" {
  let wire = "6." +
    @base64.encode(@hex.decode(FIXTURE_CT)) +
    "|ignored-hmac-signature"
  match EncString::parse(wire) {
    Asymmetric(parts) => assert_eq(@hex.encode(parts.ciphertext), FIXTURE_CT)
    _ => fail("expected Asymmetric")
  }
}

///|
test "pkcs7 unpad: rbw's table, block-aligned form" {
  // mooncrypt's unpad requires input whose length is a multiple of the block
  // size (stricter than rbw's standalone pkcs7_unpad, which accepts any
  // length). Every input that reaches unpad in mbw is CBC output or a
  // block-padded blob, so the stricter contract is fine; rbw's table is
  // reproduced with 16-byte inputs so all the semantic cases still run.
  fn rep_hex(ch : String, n : Int32, pad : String) -> String {
    let mut s = ""
    for i = 0; i < n; i = i + 1 {
      s = s + ch
    }
    s + pad
  }

  let i15 : String = rep_hex("69", 15, "01") // 15*'i' + 0x01
  let i14 : String = rep_hex("69", 14, "0202")
  let i13 : String = rep_hex("69", 13, "030303")
  let cases : Array[(String, String?)] = [
    ("", None),
    (rep_hex("10", 16, ""), Some("")), // full padding block
    (i15, Some(rep_hex("69", 15, ""))),
    (i14, Some(rep_hex("69", 14, ""))),
    (i13, Some(rep_hex("69", 13, ""))),
    (rep_hex("69", 15, "11"), None), // padding value > block size
    (rep_hex("69", 13, "020303"), None), // non-uniform padding bytes
    (rep_hex("69", 15, "00"), None), // padding value 0
    (rep_hex("02", 15, "00"), None),
  ]
  for (hex_input, expected) in cases {
    let input = unhex(hex_input)
    let outcome : String = @hex.encode(@mode.unpad(16, input)) catch {
      _ => "error"
    }
    let want : String = match expected {
      Some(h) => h
      None => "error"
    }
    assert_eq(outcome, want)
  }
}

///|
test "rsa oaep-sha1: openssl pkeyutl fixture" {
  let der = unhex(
    "308204be020100300d06092a864886f70d0101010500048204a8308204a402010002820101008de678f2ff9488587d729c2665f93d1d92eb415115b028adb5eef747a4bfd45c39077c5d8c23922a2d3ff4b3bc8c7ce402619f26f50156ab4397a58597997190434d09239c1fec3db436baf0b47414a03048fb54af7dcad6c68af3635faef5344f20e0c8956f279f0bf7f2793b8e770d1d3890bfb625420cadcaf1f6755df3fe365f2e5f494614529c60a4eaced9da7e3911195ace936e7f745c36dbea5365f8843e977361b373d9498c359ade28c67ebeeca8e755497dd836bd0ca8c25b40d46d9bd2177143f79ecc0cc884552ac91bcf091c6c504152ce6a36a7a98e0f7df3c09d5cf18a3a7f8cac75f2d304a239c94b11aadfc1bc63fb747e61b27d4ca54f02030100010282010044264342593309c48e03243160da31dae93ba933fb198e7fd717bc9520efac5ada5cd902c89230d9a6bfc79326e3c5fb6f9558ed49cfe9c2f90474cf533eb386d87bbffee53583ad22c70243263775cc754427c8c53bc1d622a68b3bd7b15c3c52207534806850fc16b06f38803cecba54a55d0765c041177bc4332eedb140c3c85fee49a89777b8e31b10dd64ca9354058bb66d057016d3efb73620927ac29679a4edb4888629fc1266c30e4d66469d1c2affa89df936868a6d25cb11e8eb523b538108417be71d7e41f79def48c26fe87f73f16b0dccb586b9c58cc6fec87ac0d0602a95ea11c464b88534b4f855c68253eb76896d7eb10453f23ae8dd87f102818100bf3239d9a3106da4436cef4f05dfdb0bda53da543920d041ad3345534e2aec47f336565bfa52bc6a284a3e7e34ae1a87ccd948da9ba3c433700476aded91b2b40a35509d2836f7e86df9afe1c2093bc5fcfe1fd9e99535a9dfdb3de0ba55634af2972b25af599f21471613e64c421a7f72da135d2eb6313f00c5a60ef77497b902818100bdfeec325f384abac8eefe044d744a8ff5e6c0597d3162c2e2aa80982e3b6292939f9f73aaedb0763a2e0d07f359bb2ff24f8811c1303de10db654c39d9e488d460435d2876aacc9eacfd782eb9184efa3ff1fdd29e5c1e844a4987d88085a22f34c77b41acd4b3d870e46d802d421ac3dfab0ba673373a0f1d08b0aea11994702818075617588bb06bbf96bf7b617f2c85327bcbb5c3ff6eec14c80f4082cb3c1c05c0fe21d34ccc2fcafc3da88f15c9042f37a7d2fb01e7b755a0afc828c175d2ab443cc2598c676b0ce7eae1b1fe3cb5d6a18ff3f38bea1ff57327adc4b5aba4f8254db1fff3bdf2ec5f46986800df34b675170b710af3be592037c548dbdb853e902818100a75fd9a80e6642bf05a034ba899936ce57ac2e2b27b4c7f233484cfcc34da16acb0dc5a45a22066040a4acea22211c5c02b4b9841a926b10c5c9a826a3c5fad829a42fde05599e5a4ab74a7d95149eed95a57ce692b04b0058e83f45e6fea49941884db3a620d075a572984a5743955e6d435948fcfd4091ba3523283c47c0a502818100a48d5721fb217110e3b5fe596c34ad4b68595a52ecbc0a6b0895ae47b711433944e3ec856c78e41b28cfb706fbf781c1d156eb7b0b10cb8902f9110d08aa1cac8ba1b99a142a2b049134b2e64ad66363efcb8a475ec7a33a16d0f04423001c3247bd07a8f99906e7056907a21c3dd2683e600450788666ec32ff20d4dc2f2243",
  )
  let ct = @hex.decode(
    "3b7092287541ae61f2359a156869f43d36795a991a5a9eac29370364815aec1f2fecbdb924be5dc5810de84b291ff7ade93bf258602319dee246932d358236dfe447f35f94f63f262e03e46acebcddb2cc51ab090572ff64bb40fe9a4ca45ed21fece8fca89208a086b09ea1934e79e8c4b86fa4d81ef665138affa9a4c31d2e5073cb0e8a19d1e94c3c379324047c1d8de7a8a9b85873730ea746c795acac7224a69ba804f06fdbdb0dcdb1c8c71b61458aedbbef9b932300fe6e3903fe56b9483db2db7e7354f7c7c26d62705436ef11efbc5cffa1a364fac6fb60bb8f8c22a5a90c8de9533f4ea07cb44b3995bd8e2ef2c5aae68c80438a974764f3b6c0e8",
  )
  let plain = (Asymmetric({ ciphertext: ct, }) : EncString).decrypt_asymmetric(
    der,
  )
  assert_eq(@hex.encode(plain), @hex.encode(@utf8.encode("org key secret")))
}

///|
test "random_iv: 16 bytes, differs between calls" {
  let a = random_iv()
  let b = random_iv()
  assert_eq(a.length(), 16)
  assert_eq(@spec.eq(a, b), false)
}

///|
/// Fixture helper: hex -> Bytes. Fixture strings are compile-time constants;
/// malformed hex here is a programming error, not a runtime condition.
fn unhex(s : String) -> Bytes {
  @hex.decode(s) catch {
    _ => abort("malformed fixture hex")
  }
}
