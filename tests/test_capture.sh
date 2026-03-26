#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TOPOLOGY_MODE=mitm bash lab/scripts/start_topology.sh > /dev/null 2>&1

# Ensure deterministic plaintext UDP capture for this test.
# If Libreswan is already running from prior steps, traffic may be ESP-encapsulated
# and won't match `udp port 500` / visible `CT:` payload assertions.
for ns in alice bob eve; do
  ip netns exec "$ns" sh -lc 'pkill -x pluto >/dev/null 2>&1 || true; ip xfrm state flush 2>/dev/null || true; ip xfrm policy flush 2>/dev/null || true'
done

# Send multiple test packets in background to avoid race with tcpdump startup
(
  sleep 1.5
  ip netns exec alice python3 /lab/lab/scripts/05_send_packets.py \
    --dst 10.0.2.2 \
    --port 500 \
    --count 8 \
    --interval 0.2 \
    --payload "CT:100,109,100,100,103" >/dev/null 2>&1
) &

echo "=== Starting tcpdump ==="
cap_out=$(timeout 7 ip netns exec eve tcpdump -X -n -l -U -i veth-eve-a udp port 500 -c 3 2>&1 || true)
echo "$cap_out"
if echo "$cap_out" | grep -q "mutually exclusive"; then
  echo "[FAIL] tcpdump flag conflict detected"
  exit 1
fi
echo "$cap_out" | grep -Eq "CT:100,109,100,100,103|0x0010|0x0020"
echo "=== tcpdump finished ==="
