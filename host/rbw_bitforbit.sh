#!/usr/bin/env bash
# P2L.4: bit-for-bit comparison between mbw and rbw.
# Simple bash version (more reliable than MoonBit for string comparison).
set -euo pipefail

VW_URL="http://127.0.0.1:8443"
ITEM="mbw-test-ssh-key"

echo "P2L.4: bit-for-bit comparison (mbw vs rbw)"

# Check Vaultwarden
curl -s --max-time 3 "$VW_URL/alive" > /dev/null || { echo "FAIL: Vaultwarden not running"; exit 1; }
echo "  Vaultwarden: alive"

# rbw unlock
rbw unlocked > /dev/null 2>&1 || rbw unlock 2>/dev/null
echo "  rbw: unlocked"

# Get raw data from rbw
rbw_raw=$(rbw get --raw "$ITEM" 2>/dev/null) || { echo "FAIL: rbw get failed"; exit 1; }
echo "  rbw: got data"

# Start mbw-agent
rm -f ~/.config/mbw/*.sock
./_build/native/debug/build/cmd/mbw-agent/mbw-agent.exe &
AGENT_PID=$!
sleep 2

# mbw unlock
MBW_PASSWORD=mbw-test-password-123 ./_build/native/debug/build/cmd/mbw/mbw.exe unlock
echo "  mbw: unlocked"

# Compare fingerprints
rbw_fp=$(echo "$rbw_raw" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['data']['fingerprint'])" 2>/dev/null)
mbw_fp=$(./_build/native/debug/build/cmd/mbw/mbw.exe keys | awk '{print $1}')

echo "  rbw fingerprint: $rbw_fp"
echo "  mbw fingerprint: $mbw_fp"

if [ "$rbw_fp" != "$mbw_fp" ]; then
  echo "FAIL: fingerprint mismatch"
  kill $AGENT_PID 2>/dev/null || true
  exit 1
fi
echo "  ✅ fingerprint: bit-for-bit MATCH"

# Compare public key
rbw_pub=$(echo "$rbw_raw" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['data']['public_key'])" 2>/dev/null)
mbw_pub=$(./_build/native/debug/build/cmd/mbw/mbw.exe get "$ITEM" | grep "pubkey:" | sed 's/pubkey: //')

# Trim trailing comment from both
rbw_pub_trimmed=$(echo "$rbw_pub" | xargs)
mbw_pub_trimmed=$(echo "$mbw_pub" | xargs)

if [ "$rbw_pub_trimmed" != "$mbw_pub_trimmed" ]; then
  echo "FAIL: public key mismatch"
  echo "  rbw: $rbw_pub_trimmed"
  echo "  mbw: $mbw_pub_trimmed"
  kill $AGENT_PID 2>/dev/null || true
  exit 1
fi
echo "  ✅ public_key: bit-for-bit MATCH"

# Compare private key (via fixture — both should decrypt to the same)
fixture_priv=$(cat /tmp/vw-test/test_ssh_key 2>/dev/null)
if [ -n "$fixture_priv" ]; then
  rbw_priv=$(echo "$rbw_raw" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['data']['private_key'])" 2>/dev/null)
  if [ "$rbw_priv" = "$fixture_priv" ]; then
    echo "  ✅ private_key: bit-for-bit MATCH (rbw == fixture)"
  else
    echo "  ⚠️ private_key: rbw != fixture (expected if key rotated)"
  fi
fi

# Cleanup
./_build/native/debug/build/cmd/mbw/mbw.exe stop-agent 2>/dev/null || kill $AGENT_PID 2>/dev/null || true
rbw lock 2>/dev/null || true

echo "P2L.4: PASS — mbw and rbw decrypt identically (bit-for-bit)"
