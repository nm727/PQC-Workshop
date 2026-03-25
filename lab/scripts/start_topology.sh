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

MODE="${TOPOLOGY_MODE:-direct}"

ALICE_NS="${ALICE_NS:-alice}"
BOB_NS="${BOB_NS:-bob}"
EVE_NS="${EVE_NS:-eve}"

ALICE_IF="${ALICE_IF:-veth-alice}"
BOB_IF="${BOB_IF:-veth-bob}"
EVE_A_IF="${EVE_A_IF:-veth-eve-a}"
EVE_B_IF="${EVE_B_IF:-veth-eve-b}"

DIRECT_ALICE_IP="${DIRECT_ALICE_IP:-10.0.0.1/24}"
DIRECT_BOB_IP="${DIRECT_BOB_IP:-10.0.0.2/24}"

MITM_ALICE_IP="${MITM_ALICE_IP:-10.0.1.1/24}"
MITM_EVE_A_IP="${MITM_EVE_A_IP:-10.0.1.254/24}"
MITM_EVE_B_IP="${MITM_EVE_B_IP:-10.0.2.254/24}"
MITM_BOB_IP="${MITM_BOB_IP:-10.0.2.2/24}"

log "TOPOLOGY" "Creating network namespaces (mode=${MODE})..."

ensure_ns() {
	local ns="$1"
	ip netns add "$ns" 2>/dev/null || true
	ip netns exec "$ns" ip link set lo up
}

delete_link_everywhere() {
	local ifname="$1"
	ip link del "$ifname" 2>/dev/null || true
	ip netns exec "$ALICE_NS" ip link del "$ifname" 2>/dev/null || true
	ip netns exec "$BOB_NS" ip link del "$ifname" 2>/dev/null || true
	ip netns exec "$EVE_NS" ip link del "$ifname" 2>/dev/null || true
}

if [[ "$MODE" == "direct" ]]; then
	ensure_ns "$ALICE_NS"
	ensure_ns "$BOB_NS"
	ensure_ns "$EVE_NS"

	delete_link_everywhere "$ALICE_IF"
	delete_link_everywhere "$BOB_IF"
	delete_link_everywhere "$EVE_A_IF"
	delete_link_everywhere "$EVE_B_IF"

	ip link add "$ALICE_IF" type veth peer name "$BOB_IF"

	ip link set "$ALICE_IF" netns "$ALICE_NS"
	ip link set "$BOB_IF" netns "$BOB_NS"

	ip netns exec "$ALICE_NS" ip addr replace "$DIRECT_ALICE_IP" dev "$ALICE_IF"
	ip netns exec "$BOB_NS" ip addr replace "$DIRECT_BOB_IP" dev "$BOB_IF"

	ip netns exec "$ALICE_NS" ip link set "$ALICE_IF" up
	ip netns exec "$BOB_NS" ip link set "$BOB_IF" up

	log "TOPOLOGY" "Topology ready: ${ALICE_NS} <-> ${BOB_NS}"
	exit 0
fi

if [[ "$MODE" == "mitm" ]]; then
	ensure_ns "$ALICE_NS"
	ensure_ns "$BOB_NS"
	ensure_ns "$EVE_NS"

	delete_link_everywhere "$ALICE_IF"
	delete_link_everywhere "$BOB_IF"
	delete_link_everywhere "$EVE_A_IF"
	delete_link_everywhere "$EVE_B_IF"

	ip link add "$ALICE_IF" type veth peer name "$EVE_A_IF"
	ip link add "$EVE_B_IF" type veth peer name "$BOB_IF"

	ip link set "$ALICE_IF" netns "$ALICE_NS"
	ip link set "$EVE_A_IF" netns "$EVE_NS"
	ip link set "$EVE_B_IF" netns "$EVE_NS"
	ip link set "$BOB_IF" netns "$BOB_NS"

	ip netns exec "$ALICE_NS" ip addr replace "$MITM_ALICE_IP" dev "$ALICE_IF"
	ip netns exec "$EVE_NS" ip addr replace "$MITM_EVE_A_IP" dev "$EVE_A_IF"
	ip netns exec "$EVE_NS" ip addr replace "$MITM_EVE_B_IP" dev "$EVE_B_IF"
	ip netns exec "$BOB_NS" ip addr replace "$MITM_BOB_IP" dev "$BOB_IF"

	ip netns exec "$ALICE_NS" ip link set "$ALICE_IF" up
	ip netns exec "$EVE_NS" ip link set "$EVE_A_IF" up
	ip netns exec "$EVE_NS" ip link set "$EVE_B_IF" up
	ip netns exec "$BOB_NS" ip link set "$BOB_IF" up

	ip netns exec "$ALICE_NS" ip route replace default via "${MITM_EVE_A_IP%/*}"
	ip netns exec "$BOB_NS" ip route replace default via "${MITM_EVE_B_IP%/*}"

	ip netns exec "$EVE_NS" sysctl -w net.ipv4.ip_forward=1 >/dev/null

	log "TOPOLOGY" "Topology ready: ${ALICE_NS} <-> ${EVE_NS} <-> ${BOB_NS}"
	log "TOPOLOGY" "MITM observation hint: ip netns exec ${EVE_NS} tcpdump -n -i ${EVE_A_IF} udp"
	exit 0
fi

log "TOPOLOGY" "Unsupported TOPOLOGY_MODE='${MODE}'. Use 'direct' or 'mitm'."
exit 1
