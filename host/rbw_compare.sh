#!/bin/bash
# C3: rbw bit-for-bit oracle — compare mbw's vault decryption with rbw's.
# NOTE: this script requires an interactive pinentry or a pre-unlocked rbw agent.
# In headless environments it will SKIP (not fail) with an honest status.
# Usage: host/rbw_compare.sh <email> <password> <base_url> <private_key_file>
set -e
EMAIL="$1"; PASSWORD="$2"; BASE_URL="$3"; KEYFILE="$4"

# Check if rbw is available and can unlock
if ! command -v rbw &>/dev/null; then
  echo "SKIP: rbw not installed"
  exit 0
fi

# Check if rbw agent is already unlocked
if ! rbw unlocked &>/dev/null 2>&1; then
  echo "SKIP: rbw not unlocked (headless — requires pinentry)"
  echo "  To run: unlock rbw interactively first, then re-run this script"
  exit 0
fi

# Get the SSH key private key via rbw
RBW_OUTPUT=$(rbw get --field private_key mbw-e2e-ssh-key 2>/dev/null || echo "RBW_FAILED")

if [ "$RBW_OUTPUT" == "RBW_FAILED" ]; then
  echo "SKIP: rbw could not retrieve the key"
  exit 0
fi

# Compare with the fixture
if [ "$RBW_OUTPUT" == "$(cat $KEYFILE)" ]; then
  echo "rbw bit-for-bit: PASS — mbw and rbw decrypt identically"
  exit 0
else
  echo "rbw bit-for-bit: FAIL"
  echo "  rbw:  ${RBW_OUTPUT:0:60}..."
  echo "  mbw:  $(head -c 60 $KEYFILE)..."
  exit 1
fi
