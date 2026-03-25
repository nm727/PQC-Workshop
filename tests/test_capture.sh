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
timeout 2 ip netns exec eve tcpdump -X -A -n -i veth-eve-a udp port 500 2>&1 || true
echo "=== tcpdump finished ==="
