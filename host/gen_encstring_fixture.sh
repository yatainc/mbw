#!/bin/sh
# Independent oracle fixtures for src/encstring tests.
# AES-256-CBC ciphertexts come from openssl; the HMAC-SHA256 MAC from
# Python; the RSA-OAEP-SHA1 ciphertext and PKCS#8 key from openssl.
# Re-run and paste outputs into src/encstring/encstring_tests.mbt.
set -e
ENC=$(python3 -c "import hashlib;print(hashlib.sha256(b'enc').hexdigest())")
MAC=$(python3 -c "import hashlib;print(hashlib.sha256(b'mac').hexdigest())")
IV="000102030405060708090a0b0c0d0e0f"
PT="mbw encstring fixture plaintext"
CT=$(printf '%s' "$PT" | openssl enc -aes-256-cbc -K "$ENC" -iv "$IV" | xxd -p | tr -d '\n')
MACH=$(printf '%s' | true; python3 - "$ENC" "$MAC" "$IV" "$CT" <<'PY'
import sys, hmac, hashlib
enc, mac, iv, ct = sys.argv[1:]
mac_b, iv_b, ct_b = bytes.fromhex(mac), bytes.fromhex(iv), bytes.fromhex(ct)
print(hmac.new(mac_b, iv_b + ct_b, hashlib.sha256).hexdigest())
PY
)
echo "enc_key: $ENC  mac_key: $MAC  iv: $IV"
echo "ct(openssl): $CT"
echo "mac(python): $MACH"
echo "empty-pt ct: $(printf '' | openssl enc -aes-256-cbc -K "$ENC" -iv "$IV" | xxd -p | tr -d '\n')"
