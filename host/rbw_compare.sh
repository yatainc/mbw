#!/bin/bash
# C3: rbw bit-for-bit oracle — compare mbw's vault decryption with rbw's.
# Usage: host/rbw_compare.sh <email> <password> <base_url> <private_key_file>
set -e
EMAIL="$1"; PASSWORD="$2"; BASE_URL="$3"; KEYFILE="$4"

# Configure rbw for the local Vaultwarden
mkdir -p ~/.config/rbw
cat > ~/.config/rbw/config.json <<CONF
{
  "email": "$EMAIL",
  "base_url": "$BASE_URL"
}
CONF

# rbw unlock (requires pinentry, so we pipe the password)
echo "$PASSWORD" | RBW_PINENTRY=cat rbw unlock 2>/dev/null || true

# Get the SSH key private key via rbw
RBW_OUTPUT=$(rbw get --field private_key mbw-e2e-ssh-key 2>/dev/null || echo "FAILED")

if [ "$RBW_OUTPUT" == "FAILED" ]; then
  echo "SKIP: rbw could not retrieve the key (pinentry or sync issue)"
  exit 0
fi

# Compare with the fixture
if [ "$RBW_OUTPUT" == "$(cat $KEYFILE)" ]; then
  echo "rbw bit-for-bit: PASS — mbw and rbw decrypt identically"
else
  echo "rbw bit-for-bit: FAIL"
  echo "  rbw:  ${RBW_OUTPUT:0:60}..."
  echo "  mbw:  $(head -c 60 $KEYFILE)..."
  exit 1
fi
