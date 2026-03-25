#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TOPOLOGY_MODE=mitm bash lab/scripts/start_topology.sh > /dev/null 2>&1

# Send a test packet in background so tcpdump has traffic to capture
(
  sleep 0.5
  ip netns exec alice python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"CT:100,109,100,100,103", ("10.0.2.2", 500))'
) &

echo "=== Starting tcpdump ==="
cap_out=$(timeout 2 ip netns exec eve tcpdump -X -n -i veth-eve-a udp port 500 2>&1 || true)
echo "$cap_out"
if echo "$cap_out" | grep -q "mutually exclusive"; then
  echo "[FAIL] tcpdump flag conflict detected"
  exit 1
fi
echo "$cap_out" | grep -Eq "CT:100,109,100,100,103|0x0010|0x0020"
echo "=== tcpdump finished ==="
