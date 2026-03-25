#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
EVENT_FILE="${EVENT_FILE:-${REPO_ROOT}/lab/data/events.log}"

log() {
	local source="$1"
	shift
	local message="$*"
	local ts
	ts="$(date '+%H:%M:%S')"
	local line="[${ts}] [${source}] ${message}"
	echo "$line"
	mkdir -p "$(dirname "$EVENT_FILE")"
	printf '%s\n' "$line" >> "$EVENT_FILE"
}

EVE_NS="${EVE_NS:-eve}"
EVE_IF="${EVE_A_IF:-veth-eve-a}"
TIMEOUT_SEC="${MITM_TIMEOUT:-10}"
TARGET_IP="${MITM_TARGET_IP:-10.0.2.2}"
TARGET_PORT="${MITM_TARGET_PORT:-500}"

log "MITM" "Starting MITM visibility demo..."
TOPOLOGY_MODE=mitm bash ./lab/scripts/start_topology.sh

log "MITM" "Starting observer in namespace ${EVE_NS} (${TIMEOUT_SEC}s)..."
ip netns exec "${EVE_NS}" timeout "${TIMEOUT_SEC}" tcpdump -n -i "${EVE_IF}" udp port "${TARGET_PORT}" -l >/tmp/mitm_capture.log 2>&1 &
SNIFF_PID=$!

sleep 1
log "MITM" "Sending custom packets from alice to bob through eve"
ip netns exec "${ALICE_NS:-alice}" python3 ./lab/scripts/05_send_packets.py --dst "${TARGET_IP}" --port "${TARGET_PORT}" --count 4 --interval 0.3 --payload "hello"

wait "${SNIFF_PID}" || true

log "MITM" "Capture output follows"
if [[ -f /tmp/mitm_capture.log ]]; then
	while IFS= read -r line; do
		log "MITM-CAPTURE" "$line"
	done < /tmp/mitm_capture.log
fi

log "MITM" "MITM visibility demo complete"
