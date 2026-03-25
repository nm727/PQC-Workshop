#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TOPOLOGY_MODE=mitm bash lab/scripts/start_topology.sh > /dev/null 2>&1

# Quick test: send a packet from alice to bob
(
  sleep 0.5
  ip netns exec alice python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"CT:1,2,3,4,5", ("10.0.2.2", 500)); s.close()'
) &

cap_out=$(timeout 3 ip netns exec eve tcpdump -X -n -i veth-eve-a udp port 500 -l 2>&1 || true)
echo "$cap_out"
if echo "$cap_out" | grep -q "mutually exclusive"; then
  echo "[FAIL] tcpdump flag conflict detected"
  exit 1
fi
echo "$cap_out" | grep -Eq "CT:1,2,3,4,5|0x0010|0x0020"
