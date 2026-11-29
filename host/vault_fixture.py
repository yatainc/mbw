#!/usr/bin/env python3
"""P2L fixture: register a test account on a local Vaultwarden instance,
create an SSH key cipher, and write the account details for the MoonBit
verify loop. Run BEFORE host/vault_e2e.
Usage: python3 host/vault_fixture.py http://127.0.0.1:8443
"""
import sys, os, json, hashlib, hmac, base64, subprocess, time
import urllib.request

sys.path.insert(0, [d for d in __import__('glob').glob('/nix/store/*pycryptodome*/lib/python3.14/site-packages')][0])
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8443"
OUT = "/tmp/vw-e2e"
EMAIL = "mbw-e2e@example.com"
PASSWORD = "mbw-e2e-password"
KDF_ITER = 100000

os.makedirs(OUT + "/data", exist_ok=True)

def hkdf_expand(prk, info, length=32):
    t, okm, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t; i += 1
    return okm[:length]

def encrypt_type2(plaintext, ek, mk):
    iv = get_random_bytes(16)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    cipher = AES.new(ek, AES.MODE_CBC, iv)
    ct = cipher.encrypt(padded)
    mac = hmac.new(mk, iv + ct, hashlib.sha256).digest()
    return "2." + base64.b64encode(iv).decode() + "|" + base64.b64encode(ct).decode() + "|" + base64.b64encode(mac).decode()

def post(url, data, headers=None):
    req = urllib.request.Request(url, json.dumps(data).encode(), {"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req) as resp:
            body = resp.read()
            try:
                return resp.status, json.loads(body)
            except:
                return resp.status, body.decode()
    except urllib.error.HTTPError as e:
        body = e.read()
        try:
            return e.code, json.loads(body)
        except:
            return e.code, body.decode()

# Derive keys
mk = hashlib.pbkdf2_hmac('sha256', PASSWORD.encode(), EMAIL.encode(), KDF_ITER, 32)
enc_key = hkdf_expand(mk, b"enc")
mac_key = hkdf_expand(mk, b"mac")
auth_hash = hashlib.pbkdf2_hmac('sha256', mk, PASSWORD.encode(), 1, 32)
auth_hash_b64 = base64.b64encode(auth_hash).decode()

# Generate user key and RSA keypair
user_key = get_random_bytes(64)
rsa_key = RSA.generate(2048)
rsa_der = rsa_key.export_key(format='DER', pkcs=8)
pad_len = 16 - (len(rsa_der) % 16)
rsa_padded = rsa_der + bytes([pad_len]) * pad_len

protected_key = encrypt_type2(user_key, enc_key, mac_key)
protected_private_key = encrypt_type2(rsa_padded, user_key[:32], user_key[32:])

# 1. Get verification token
print("1. Getting verification token...")
status, resp = post(BASE + "/identity/accounts/register/send-verification-email", {"email": EMAIL, "name": None})
if status != 200:
    print(f"   FAIL: {status} {resp}"); sys.exit(1)
token = resp if isinstance(resp, str) else resp.get("token", str(resp))
print(f"   Token received ({len(token)} chars)")

# 2. Click verification
print("2. Clicking verification...")
status, resp2 = post(BASE + "/identity/accounts/register/verification-email-clicked", {"email": EMAIL, "emailVerificationToken": token})
# May 404 if not needed — continue anyway

# 3. Register
print("3. Registering...")
reg = {
    "email": EMAIL,
    "name": None,
    "masterPasswordHash": auth_hash_b64,
    "masterPasswordHint": None,
    "key": protected_key,
    "keys": {
        "publicKey": base64.b64encode(rsa_key.publickey().export_key(format='DER', pkcs=8)).decode(),
        "encryptedPrivateKey": protected_private_key,
    },
    "kdf": 0,
    "kdfIterations": KDF_ITER,
    "emailVerificationToken": token,
}
status, resp = post(BASE + "/identity/accounts/register/finish", reg)
if status != 200:
    print(f"   FAIL: {status} {json.dumps(resp)[:200]}"); sys.exit(1)
print("   Registered")

# 4. Login to get access token
print("4. Logging in...")
login_data = f"grant_type=password&scope=api%20offline_access&username={EMAIL.replace('@','%40')}&password={auth_hash_b64}&client_id=cli&deviceType=8&deviceIdentifier=mbw-e2e&deviceName=mbw&devicePushToken=&twoFactorToken=&twoFactorProvider="
req = urllib.request.Request(BASE + "/identity/connect/token", login_data.encode(), {"Content-Type": "application/x-www-form-urlencoded"})
with urllib.request.urlopen(req) as r:
    token_resp = json.loads(r.read())
access_token = token_resp["access_token"]
print(f"   access_token: {access_token[:30]}...")

# 5. Get user ID from sync
print("5. Getting user ID...")
req = urllib.request.Request(BASE + "/api/sync", headers={"Authorization": f"Bearer {access_token}", "Bitwarden-Client-Version": "2024.12.0"})
with urllib.request.urlopen(req) as r:
    sync = json.loads(r.read())
user_id = sync["profile"]["id"]
print(f"   user_id: {user_id}")

# 6. Generate SSH key and create cipher
print("6. Creating SSH key cipher...")
keypath = OUT + "/test_ssh_key"
subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "vault-e2e", "-f", keypath, "-q"], check=True)
with open(keypath) as f:
    private_key_text = f.read()
with open(keypath + ".pub") as f:
    public_key_text = f.read().strip()
fp = subprocess.run(["ssh-keygen", "-lf", keypath], capture_output=True, text=True).stdout.split()[1]

name_enc = encrypt_type2(b"mbw-e2e-ssh-key", user_key[:32], user_key[32:])
private_key_enc = encrypt_type2(private_key_text.encode(), user_key[:32], user_key[32:])
public_key_enc = encrypt_type2(public_key_text.encode(), user_key[:32], user_key[32:])
fingerprint_enc = encrypt_type2(fp.encode(), user_key[:32], user_key[32:])

cipher = {
    "type": 5,
    "name": name_enc,
    "sshKey": {
        "privateKey": private_key_enc,
        "publicKey": public_key_enc,
        "keyFingerprint": fingerprint_enc,
    },
    "organizationId": None,
    "folderId": None,
    "encryptedFor": user_id,
}
req = urllib.request.Request(BASE + "/api/ciphers", json.dumps(cipher).encode(), {"Content-Type": "application/json", "Authorization": f"Bearer {access_token}"})
with urllib.request.urlopen(req) as r:
    cipher_resp = json.loads(r.read())
print(f"   Cipher created: {cipher_resp.get('id', '?')}")

# 7. Write the fixture files
print("7. Writing fixtures...")
with open(OUT + "/account.json", "w") as f:
    json.dump({"email": EMAIL, "password": PASSWORD, "kdf": 0, "kdfIterations": KDF_ITER, "master_key": mk.hex(), "user_key": user_key.hex()}, f)
os.chmod(OUT + "/account.json", 0o600)  # M10: protect fixture secrets
print(f"   {OUT}/account.json")
os.chmod(OUT + "/test_ssh_key", 0o600)  # M10: protect SSH private key
print(f"   {OUT}/test_ssh_key + .pub (0600)")
print("\nFixture complete — run: nix develop -c moon run host/vault_e2e --target native")
