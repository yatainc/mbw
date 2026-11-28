#!/usr/bin/env python3
"""Independent oracle for src/kdf tests (Python 3 stdlib only).

Regenerate the hex fixtures in src/kdf/kdf_test.mbt by running this file.
Mirrors rbw src/identity.rs: master_key = PBKDF2-HMAC-SHA256(password,
lowercased email, iterations); auth_hash = PBKDF2(master_key, password, 1);
enc/mac = HKDF-Expand from the master key as PRK (from_prk, unsalted).
"""
import hashlib, hmac

def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    t, okm, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]

email = "User@Example.com "          # exercises trim + lowercase
password = "correct horse battery staple"
iterations = 10000

salt = email.strip().lower().encode()
mk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations, 32)
auth = hashlib.pbkdf2_hmac('sha256', mk, password.encode(), 1, 32)
print("master_key:", mk.hex())
print("auth_hash:", auth.hex())
print("enc_key:", hkdf_expand(mk, b"enc").hex())
print("mac_key:", hkdf_expand(mk, b"mac").hex())
