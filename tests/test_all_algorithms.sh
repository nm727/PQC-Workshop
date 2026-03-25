#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "========================================"
echo "PQC-LAB Flexible Weak Algorithm Tests"
echo "========================================"
echo ""

declare -a algorithms=("xor-phi15" "xor-phi21" "xor-phi35")
declare -a messages=("hello" "crypto" "quantum")

for i in "${!algorithms[@]}"; do
    algo="${algorithms[$i]}"
    msg="${messages[$i]}"

    echo "Test $((i+1)): Algorithm=$algo, Message=$msg"
    echo "---"

    TOPOLOGY_MODE=mitm bash lab/scripts/start_topology.sh > /dev/null 2>&1
    output=$(python3 lab/scripts/09_quantum_mitm_flow.py \
        --mode mitm \
        --strategy strip-pqc \
        --weak-algo "$algo" \
        --message "$msg" \
        --config lab/configs/ipsec.conf \
        --no-collect-evidence \
        --no-start-libreswan \
        --no-live-capture 2>&1)

    # Assert that protocol-selection evidence appears before weak-model narrative.
    echo "$output" | grep -E "^\[[0-9:]+\] \[NEGOTIATION\] Protocol selection" >/dev/null

    # Keep concise success view for each test case.
    echo "$output" | grep -E "^\[[0-9:]+\] \[QUANTUM\].*Eve decoded|^\[[0-9:]+\] \[SUMMARY\].*Verification"

    echo ""
done

echo "========================================"
echo "All algorithm tests complete!"
echo "========================================"
