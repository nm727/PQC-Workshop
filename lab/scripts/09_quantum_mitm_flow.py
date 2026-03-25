#!/usr/bin/env python3
"""
PQC Lab - MITM Downgrade + Quantum Break Demonstration.

Main orchestration script for the 5-phase attack flow:
1. Negotiation: Parse IKE proposals
2. Attack Path: Deploy MITM strategy
3. Interception: Capture ciphertext via tcpdump
4. Quantum Break: Factor weak RSA, recover plaintext
5. Summary: Report success/failure

Flow is controlled by CLI args. All component logic is delegated to lib/ modules.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Import modular components
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lib.logging import log, log_section, hexdump_lines, write_text
from lib.network import (
    ns_exists, run_cmd_text, log_eve_network_state,
    send_ciphertext_from_alice, capture_ciphertext_from_eve, parse_tcpdump_detailed,
)
from lib.crypto import (
    WEAK_ALGORITHMS, demo_quantum_break, select_weak_algo, top_counts,
)
from lib.evidence import (
    new_run_artifact_dir, collect_runtime_evidence, try_start_libreswan_namespaces,
    detect_protocol_selection_from_evidence, parse_ike_line, parse_runtime_ike_from_evidence,
    parse_runtime_mode_from_evidence, parse_ppk_usage_from_evidence,
)
from lib.mitm import split_ike, join_ike, apply_mitm_strategy


REPO_ROOT = Path(__file__).resolve().parents[2]
EVENT_FILE = REPO_ROOT / "lab/data/events.log"


def resolve_default_config() -> str:
    if Path("/etc/ipsec.conf").exists():
        return "/etc/ipsec.conf"
    return "lab/configs/ipsec.conf"


def parse_args() -> argparse.Namespace:
    available_algos = ["auto"] + list(WEAK_ALGORITHMS.keys())
    parser = argparse.ArgumentParser(
        description="PQC MITM downgrade + quantum break attack simulation (5-phase flow)"
    )
    parser.add_argument("--message", default="hello", help="Message Alice sends to Bob")
    parser.add_argument("--mode", choices=["auto", "direct", "mitm"], default="auto")
    parser.add_argument("--strategy", choices=["none", "strip-pqc", "packet-drop", "legacy-downgrade"], default="strip-pqc")
    parser.add_argument("--weak-algo", choices=available_algos, default="auto",
                        help=f"Weak algorithm: {', '.join(available_algos)}")
    parser.add_argument("--config", default=resolve_default_config())
    parser.add_argument("--alice-ns", default="alice")
    parser.add_argument("--bob-ns", default="bob")
    parser.add_argument("--eve-ns", default="eve")
    parser.add_argument("--eve-if", default="veth-eve-a")
    parser.add_argument("--bob-ip", default="10.0.2.2")
    parser.add_argument("--port", type=int, default=500)
    parser.add_argument("--packet-count", type=int, default=1)
    parser.add_argument("--packet-interval", type=float, default=0.2)
    parser.add_argument("--payload-override", default=None)
    parser.add_argument("--capture-timeout", type=int, default=4)
    parser.add_argument("--live-capture", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--collect-evidence", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--start-libreswan", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--evidence-dir", default=str(REPO_ROOT / "lab/data/runs"))
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    
    # Determine mode (auto-detect MITM topology)
    mode = args.mode
    if mode == "auto":
        mode = "mitm" if (Path("/var/run/netns/eve").exists() or os.environ.get("TOPOLOGY_MODE") == "mitm") else "direct"
    
    # Setup
    config_path = Path(args.config)
    offered = parse_ike_line(config_path)
    run_dir = new_run_artifact_dir(args.evidence_dir)
    
    # PHASE 1: NEGOTIATION
    if mode == "mitm":
        forwarded, strategy_desc = apply_mitm_strategy(offered, args.strategy, eve_ns=args.eve_ns)
    else:
        forwarded, strategy_desc = offered, "No MITM (direct path)"
    
    # Collect runtime evidence (best-effort)
    if args.collect_evidence and mode == "mitm" and all(ns_exists(ns) for ns in [args.alice_ns, args.bob_ns, args.eve_ns]):
        if args.start_libreswan:
            try_start_libreswan_namespaces(REPO_ROOT, run_dir)
        collect_runtime_evidence(run_dir, args.eve_ns, args.eve_if, [args.alice_ns, args.bob_ns, args.eve_ns])
    
    # Parse runtime evidence
    runtime_offered, runtime_offered_source = parse_runtime_ike_from_evidence(run_dir)
    effective_offered = runtime_offered if runtime_offered else offered
    runtime_mode, runtime_mode_source = parse_runtime_mode_from_evidence(run_dir)
    ppk_evidence, ppk_evidence_source = parse_ppk_usage_from_evidence(run_dir)
    
    # Recompute downgrade effect from runtime when available
    if mode == "mitm" and runtime_offered and args.strategy == "strip-pqc":
        forwarded, strategy_desc = apply_mitm_strategy(effective_offered, args.strategy, eve_ns=None)
    elif mode == "mitm" and args.strategy == "none":
        forwarded, strategy_desc = effective_offered, "No downgrade applied"
    
    runtime_selection, runtime_source = detect_protocol_selection_from_evidence(run_dir)
    protocol_selection = runtime_selection if runtime_selection else forwarded
    
    # Persist protocol selection artifacts
    write_text(run_dir / "protocol_selection.txt", protocol_selection)
    write_text(run_dir / "protocol_selection_source.txt", runtime_source if runtime_selection else "fallback")
    _cipher_sel, _kex_sel = split_ike(protocol_selection)
    write_text(run_dir / "kex_tokens.txt", ",".join(_kex_sel))
    write_text(run_dir / "ppk_evidence.txt", ppk_evidence if ppk_evidence else "none")
    
    log_section("PHASE 1/5 - NEGOTIATION", EVENT_FILE)
    log("NEGOTIATION", f"Config: {config_path}", EVENT_FILE)
    log("NEGOTIATION", f"Artifacts: {run_dir}", EVENT_FILE)
    if runtime_offered and runtime_offered != offered:
        log("NEGOTIATION", f"Alice offered (config): {offered}", EVENT_FILE)
        log("NEGOTIATION", f"Alice offered (runtime from {runtime_offered_source}): {runtime_offered}", EVENT_FILE)
    else:
        log("NEGOTIATION", f"Alice offered: {effective_offered}", EVENT_FILE)
    if runtime_mode:
        log("NEGOTIATION", f"Runtime mode ({runtime_mode_source}): {runtime_mode}", EVENT_FILE)
    if ppk_evidence:
        log("NEGOTIATION", f"PPK evidence ({ppk_evidence_source}): {ppk_evidence}", EVENT_FILE)
    log("NEGOTIATION", f"Downgrade mechanism: {strategy_desc}", EVENT_FILE)
    log("NEGOTIATION", f"Bob receives: {forwarded}", EVENT_FILE)
    if runtime_selection:
        log("NEGOTIATION", f"Protocol selection (runtime {runtime_source}): {protocol_selection}", EVENT_FILE)
    else:
        log("NEGOTIATION", f"Protocol selection (fallback): {protocol_selection}", EVENT_FILE)
    log("NEGOTIATION", f"Available weak algorithms: {', '.join(WEAK_ALGORITHMS.keys())}", EVENT_FILE)
    log("FLOW", f"Alice plaintext: {args.message}", EVENT_FILE)
    
    # Check if we're in MITM mode
    if mode != "mitm":
        log("FLOW", "Direct path: Eve not inline; no MITM decryption demo", EVENT_FILE)
        return
    
    # PHASE 2: ATTACK PATH
    log_section("PHASE 2/5 - ATTACK PATH", EVENT_FILE)
    log("FLOW", f"Eve in path with strategy={args.strategy}", EVENT_FILE)
    
    if args.strategy == "packet-drop" and ns_exists(args.eve_ns):
        log_eve_network_state(args.eve_ns, EVENT_FILE)
    
    # Check if causal downgrade is demonstrated.
    # Use config offer as ground truth when runtime is already in classical-fallback mode.
    offered_has_pqc_cfg = any(token in offered.lower() for token in ["mlkem", "kyber"])
    offered_has_pqc_eff = any(token in effective_offered.lower() for token in ["mlkem", "kyber"])
    offered_has_pqc = offered_has_pqc_eff or offered_has_pqc_cfg
    forwarded_has_pqc = any(token in forwarded.lower() for token in ["mlkem", "kyber"])
    selected_has_pqc = any(token in protocol_selection.lower() for token in ["mlkem", "kyber"])
    runtime_is_classical_fallback = bool(runtime_mode and "classical-fallback" in runtime_mode.lower())
    
    downgrade_causally_demonstrated = False
    if args.strategy == "legacy-downgrade":
        downgrade_causally_demonstrated = True
    elif args.strategy == "strip-pqc":
        # Accept either explicit token stripping or runtime classical fallback note.
        downgrade_causally_demonstrated = (offered_has_pqc and (not forwarded_has_pqc)) or runtime_is_classical_fallback
    elif args.strategy == "packet-drop":
        packet_drop_active = "iptables" in strategy_desc
        downgrade_causally_demonstrated = packet_drop_active and (
            (offered_has_pqc and (not selected_has_pqc)) or runtime_is_classical_fallback
        )
    
    if args.strategy == "none":
        log("FLOW", "No downgrade configured; observational only", EVENT_FILE)
        log_section("PHASE 5/5 - SUMMARY", EVENT_FILE)
        log("SUMMARY", "Stopping before quantum-break (no causal downgrade)", EVENT_FILE)
        return
    
    if not downgrade_causally_demonstrated:
        log("FLOW", "Causal downgrade not demonstrated", EVENT_FILE)
        log_section("PHASE 5/5 - SUMMARY", EVENT_FILE)
        log("SUMMARY", "Stopping before quantum-break (no causal downgrade)", EVENT_FILE)
        return

    if runtime_is_classical_fallback:
        log("FLOW", "Runtime reported classical-fallback; proceeding with weak-crypto simulation", EVENT_FILE)
    
    if selected_has_pqc and args.strategy != "legacy-downgrade":
        log("FLOW", "PQC still advertised; assuming runtime classical fallback (packet drop effect)", EVENT_FILE)
    
    # PHASE 3: INTERCEPTION + QUANTUM BREAK
    log_section("PHASE 3/5 - INTERCEPTION", EVENT_FILE)
    
    chosen_weak = select_weak_algo(protocol_selection, args.weak_algo)
    algo_config = WEAK_ALGORITHMS[chosen_weak]
    ciphertext, details, counts, n, phi_eve = demo_quantum_break(args.message, chosen_weak)
    
    log("SIMULATION", f"Weak model: {chosen_weak} (N={algo_config.n}, phi={algo_config.phi})", EVENT_FILE)
    
    intercepted_cipher = ciphertext
    interception_summary = "Synthetic payload (live capture unavailable)"
    
    if args.live_capture and ns_exists(args.alice_ns) and ns_exists(args.eve_ns):
        try:
            captured, packet_data = capture_ciphertext_from_eve(
                args.eve_ns, args.eve_if, args.port, args.capture_timeout,
                trigger_send=lambda: send_ciphertext_from_alice(
                    args.alice_ns, args.bob_ip, args.port, ciphertext,
                    packet_count=max(1, args.packet_count),
                    packet_interval=max(0.0, args.packet_interval),
                    payload_override=args.payload_override,
                ),
            )
            if captured is not None:
                intercepted_cipher = captured
                interception_summary = "Live UDP packet captured and parsed"
                log("INTERCEPT", f"✓ Ciphertext from tcpdump: {intercepted_cipher}", EVENT_FILE)
                if packet_data.get("packet_size"):
                    log("INTERCEPT", f"  Packet size: {packet_data['packet_size']} bytes", EVENT_FILE)
            else:
                log("INTERCEPT", "⚠ tcpdump capture: parsing used synthetic ciphertext", EVENT_FILE)
                if packet_data.get("packet_size"):
                    log("INTERCEPT", f"  Captured packet size: {packet_data['packet_size']} bytes", EVENT_FILE)
        except Exception as exc:
            log("INTERCEPT", f"Live capture failed ({type(exc).__name__}): {exc}", EVENT_FILE)
            interception_summary = "Live capture failed; using synthetic"
    else:
        log("INTERCEPT", "Live capture disabled or namespaces unavailable", EVENT_FILE)
    
    log("INTERCEPT", f"Intercepted ciphertext: {intercepted_cipher}", EVENT_FILE)
    log("INTERCEPT", f"  Hex: {','.join(f'{b:02x}' for b in intercepted_cipher)}", EVENT_FILE)
    
    # PHASE 4: QUANTUM BREAK
    log_section("PHASE 4/5 - QUANTUM BREAK", EVENT_FILE)
    eve_plain = algo_config.decrypt_fn(intercepted_cipher, phi_eve)
    
    log("QUANTUM", f"Qiskit: {sum(counts.values())} shots, {len(counts)} unique states", EVENT_FILE)
    log("QUANTUM", f"Top measurement outcomes: {top_counts(counts, n=10)}", EVENT_FILE)
    log("QUANTUM", f"Shor: N={n} → factors=({algo_config.p}, {algo_config.q}), phi({n})={phi_eve}", EVENT_FILE)
    log("QUANTUM", details, EVENT_FILE)
    log("QUANTUM", f"Eve decoded: {eve_plain}", EVENT_FILE)
    
    # PHASE 5: SUMMARY
    log_section("PHASE 5/5 - SUMMARY", EVENT_FILE)
    log("SUMMARY", "=== Attack Flow Complete ===", EVENT_FILE)
    log("SUMMARY", f"1. Negotiation: '{offered}' → mechanism: {strategy_desc}", EVENT_FILE)
    log("SUMMARY", f"2. Protocol selection: '{protocol_selection}' (simulated as: {chosen_weak})", EVENT_FILE)
    log("SUMMARY", f"3. Interception: {interception_summary}", EVENT_FILE)
    log("SUMMARY", f"4. Quantum demo: N={n}, phi({n})={phi_eve}", EVENT_FILE)
    log("SUMMARY", f"5. Decryption: Eve recovered = '{eve_plain}'", EVENT_FILE)
    
    status = "✓ PASS" if eve_plain == args.message else "✗ FAIL"
    log("SUMMARY", f"Verification: {status} (expected '{args.message}')", EVENT_FILE)


if __name__ == "__main__":
    main()
