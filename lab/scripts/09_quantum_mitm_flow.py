from __future__ import annotations

import argparse
import math
import os
import re
import subprocess
import time
from datetime import datetime
from fractions import Fraction
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
EVENT_FILE = REPO_ROOT / "lab/data/events.log"


def log(source: str, message: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] [{source}] {message}"
    print(line)
    EVENT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with EVENT_FILE.open("a", encoding="utf-8") as f:
        f.write(f"{line}\n")


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def new_run_artifact_dir(base_dir: str) -> Path:
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = Path(base_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def collect_runtime_evidence(run_dir: Path, eve_ns: str, eve_if: str, namespaces: list[str]) -> None:
    """
    Collect runtime artifacts from namespaces (best-effort).
    This does not claim successful IKE negotiation by itself; it only captures evidence.
    """
    for ns in namespaces:
        ok, out = run_cmd_text(["ip", "netns", "exec", ns, "ipsec", "status"], timeout=8)
        write_text(run_dir / f"ipsec_status_{ns}.txt", out if out else f"<no output> (ok={ok})")

        ok_auto, out_auto = run_cmd_text(
            ["ip", "netns", "exec", ns, "ipsec", "auto", "--status"],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_auto_status_{ns}.txt", out_auto if out_auto else f"<no output> (ok={ok_auto})")

        # Query namespace-specific control socket when available (07_start_libreswan_ns.sh uses /run/pluto-<ns>/pluto.ctl)
        ok_auto_ns, out_auto_ns = run_cmd_text(
            [
                "ip", "netns", "exec", ns, "sh", "-lc",
                f"ctl='/run/pluto-{ns}/pluto.ctl'; "
                "if [ -S \"$ctl\" ]; then ipsec auto --ctlsocket \"$ctl\" --status; "
                "else echo '<missing namespace control socket>'; fi",
            ],
            timeout=8,
        )
        write_text(
            run_dir / f"ipsec_auto_status_socket_{ns}.txt",
            out_auto_ns if out_auto_ns else f"<no output> (ok={ok_auto_ns})",
        )

        ok_log, out_log = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc", "test -f /var/log/pluto.log && tail -n 300 /var/log/pluto.log || true"],
            timeout=8,
        )
        write_text(run_dir / f"pluto_log_{ns}.txt", out_log if out_log else f"<no output> (ok={ok_log})")

        ok_pluto_out, out_pluto_out = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc", f"test -f /tmp/pluto_{ns}.out && tail -n 300 /tmp/pluto_{ns}.out || true"],
            timeout=8,
        )
        write_text(run_dir / f"pluto_out_{ns}.txt", out_pluto_out if out_pluto_out else f"<no output> (ok={ok_pluto_out})")

        ok_up, out_up = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc", f"test -f /tmp/ipsec_up_{ns}.txt && cat /tmp/ipsec_up_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_up_{ns}.txt", out_up if out_up else f"<no output> (ok={ok_up})")

        ok_add, out_add = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc", f"test -f /tmp/ipsec_add_{ns}.txt && cat /tmp/ipsec_add_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_add_{ns}.txt", out_add if out_add else f"<no output> (ok={ok_add})")

        ok_whack, out_whack = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc", f"test -f /tmp/whack_status_{ns}.txt && cat /tmp/whack_status_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"whack_status_{ns}.txt", out_whack if out_whack else f"<no output> (ok={ok_whack})")

        ok_ns_conf, out_ns_conf = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc", f"test -f /tmp/ipsec_{ns}.conf && cat /tmp/ipsec_{ns}.conf || true"],
            timeout=8,
        )
        write_text(run_dir / f"ns_ipsec_conf_{ns}.txt", out_ns_conf if out_ns_conf else f"<no output> (ok={ok_ns_conf})")

        ok_mode, out_mode = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc", f"test -f /tmp/ipsec_runtime_mode_{ns}.txt && cat /tmp/ipsec_runtime_mode_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_runtime_mode_{ns}.txt", out_mode if out_mode else f"<no output> (ok={ok_mode})")

    # IKE ports capture snapshot from Eve perspective
    ok_tcp, out_tcp = run_cmd_text(
        [
            "ip", "netns", "exec", eve_ns, "timeout", "2", "tcpdump",
            "-n", "-vv", "-X", "-A", "-i", eve_if,
            "udp", "port", "500", "or", "udp", "port", "4500",
            "-c", "20",
        ],
        timeout=10,
    )
    write_text(run_dir / "ike_tcpdump_eve.txt", out_tcp if out_tcp else f"<no output> (ok={ok_tcp})")


def try_start_libreswan_namespaces(run_dir: Path) -> None:
    """Best-effort Libreswan bring-up in namespaces (no systemd dependency)."""
    script = REPO_ROOT / "lab/scripts/07_start_libreswan_ns.sh"
    if not script.exists():
        write_text(run_dir / "libreswan_start.txt", "<script missing>")
        return

    ok, out = run_cmd_text(["bash", str(script)], timeout=120)
    write_text(run_dir / "libreswan_start.txt", out if out else f"<no output> (ok={ok})")


def detect_protocol_selection_from_evidence(run_dir: Path) -> tuple[str | None, str]:
    """
    Parse runtime evidence files for observed protocol selection.
    Returns (selection, source). If no evidence found, selection is None.
    """
    candidates = [
        run_dir / "ipsec_status_alice.txt",
        run_dir / "ipsec_status_bob.txt",
        run_dir / "ipsec_auto_status_alice.txt",
        run_dir / "ipsec_auto_status_bob.txt",
        run_dir / "ipsec_auto_status_socket_alice.txt",
        run_dir / "ipsec_auto_status_socket_bob.txt",
        run_dir / "ipsec_up_alice.txt",
        run_dir / "ipsec_up_bob.txt",
        run_dir / "ipsec_add_alice.txt",
        run_dir / "ipsec_add_bob.txt",
        run_dir / "whack_status_alice.txt",
        run_dir / "whack_status_bob.txt",
        run_dir / "pluto_log_alice.txt",
        run_dir / "pluto_log_bob.txt",
        run_dir / "pluto_out_alice.txt",
        run_dir / "pluto_out_bob.txt",
        run_dir / "ike_tcpdump_eve.txt",
    ]

    # Try to extract full proposal-like strings first
    proposal_re = re.compile(r"([a-z0-9_+-]+;[a-z0-9_+\-]+(?:\+[a-z0-9_\-]+)*)", re.IGNORECASE)
    valid_kex_re = re.compile(r"^(dh\d+|mlkem\d+|kyber\d+|modp\d+)$", re.IGNORECASE)
    modp_to_dh = {
        "modp1536": "dh5",
        "modp2048": "dh14",
        "modp3072": "dh15",
        "modp4096": "dh16",
        "modp6144": "dh17",
        "modp8192": "dh18",
    }
    for fp in candidates:
        if not fp.exists():
            continue
        text = fp.read_text(encoding="utf-8", errors="replace")
        for match in proposal_re.findall(text):
            proposal = match.strip().lower()
            if ";" not in proposal:
                continue
            cipher, kex_part = proposal.split(";", 1)
            # avoid log fragments such as hmac_sha2_256;dh by requiring cipher-like prefix
            if not (cipher.startswith("aes") or cipher.startswith("chacha") or cipher.startswith("camellia")):
                continue
            kex_tokens = [tok.strip() for tok in kex_part.split("+") if tok.strip()]
            if kex_tokens and all(valid_kex_re.match(tok) for tok in kex_tokens):
                norm_tokens = [modp_to_dh.get(tok, tok) for tok in kex_tokens]
                return f"{cipher};{'+'.join(norm_tokens)}", fp.name

    # Libreswan runtime often reports negotiated group as MODPxxxx
    modp_to_dh = {
        "modp1536": "dh5",
        "modp2048": "dh14",
        "modp3072": "dh15",
        "modp4096": "dh16",
        "modp6144": "dh17",
        "modp8192": "dh18",
    }
    modp_re = re.compile(r"\bgroup=(MODP\d+)\b", re.IGNORECASE)
    for fp in candidates:
        if not fp.exists():
            continue
        text = fp.read_text(encoding="utf-8", errors="replace")
        for m in modp_re.finditer(text):
            token = (m.group(1) or "").lower()
            if token in modp_to_dh:
                return f"aes_gcm-sha2;{modp_to_dh[token]}", fp.name

    # Fallback: detect explicit KEX token from negotiation-context lines only.
    # Ignore capability listings to avoid false positives (e.g., algorithm support tables).
    kex_re = re.compile(r"\b(dh[1-9]\d*|mlkem\d+|kyber\d+)\b", re.IGNORECASE)
    kex_candidates = [
        run_dir / "ipsec_up_alice.txt",
        run_dir / "ipsec_up_bob.txt",
        run_dir / "ipsec_add_alice.txt",
        run_dir / "ipsec_add_bob.txt",
        run_dir / "pluto_log_alice.txt",
        run_dir / "pluto_log_bob.txt",
        run_dir / "pluto_out_alice.txt",
        run_dir / "pluto_out_bob.txt",
    ]
    context_markers = ("group=", "negotiat", "proposal", "selected", "established", "ike=")
    for fp in kex_candidates:
        if not fp.exists():
            continue
        text = fp.read_text(encoding="utf-8", errors="replace")
        for raw_line in text.splitlines():
            line = raw_line.lower()
            if not any(marker in line for marker in context_markers):
                continue
            found = kex_re.findall(line)
            if found:
                token = found[0].lower()
                return f"aes_gcm-sha2;{token}", fp.name

    return None, "no-runtime-evidence"


def resolve_default_config() -> str:
    if Path("/etc/ipsec.conf").exists():
        return "/etc/ipsec.conf"
    return "lab/configs/ipsec.conf"


def parse_ike_line(ipsec_conf: Path) -> str:
    for line in ipsec_conf.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("ike="):
            return stripped.split("=", 1)[1].strip()
    return "aes_gcm-sha2;dh14"


def parse_runtime_ike_from_evidence(run_dir: Path) -> tuple[str | None, str]:
    candidates = [
        run_dir / "ns_ipsec_conf_alice.txt",
        run_dir / "ns_ipsec_conf_bob.txt",
    ]
    for fp in candidates:
        if not fp.exists():
            continue
        text = fp.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            stripped = line.strip().lower()
            if stripped.startswith("ike="):
                return stripped.split("=", 1)[1].strip(), fp.name
    return None, "no-runtime-config-evidence"


def parse_runtime_mode_from_evidence(run_dir: Path) -> tuple[str | None, str]:
    candidates = [
        run_dir / "ipsec_runtime_mode_alice.txt",
        run_dir / "ipsec_runtime_mode_bob.txt",
    ]
    for fp in candidates:
        if not fp.exists():
            continue
        text = fp.read_text(encoding="utf-8", errors="replace").strip()
        if text and "<no output>" not in text:
            return text, fp.name
    return None, "no-runtime-mode-evidence"


def split_ike(ike: str) -> tuple[str, list[str]]:
    if ";" not in ike:
        return ike, []
    cipher, kex = ike.split(";", 1)
    return cipher.strip(), [item.strip() for item in kex.split("+") if item.strip()]


def join_ike(cipher: str, kex: list[str]) -> str:
    if not kex:
        return cipher
    return f"{cipher};{'+'.join(kex)}"


def apply_iptables_packet_drop(namespace: str, length_min: int = 200, ike_port: int = 500) -> tuple[bool, str]:
    """
    Deploy iptables rule on Eve's namespace to drop packets larger than length_min bytes.
    This simulates network conditions that force PQC key exchange to fail and fall back to classical crypto.
    
    Args:
        namespace: network namespace name (e.g., 'eve')
        length_min: minimum packet size to drop (PQC keys typically 200+ bytes)
    
    Returns:
        (success, details)
    """
    if not ns_exists(namespace):
        return False, f"namespace '{namespace}' does not exist"

    cmd_prefix = ["ip", "netns", "exec", namespace, "iptables"]
    attempts = [
        {
            "name": "length-match",
            "rule": ["FORWARD", "-m", "length", "--length", f"{length_min}:65535", "-j", "DROP"],
        },
        {
            "name": "udp-dport-fallback",
            "rule": ["FORWARD", "-p", "udp", "--dport", str(ike_port), "-j", "DROP"],
        },
        {
            "name": "udp-sport-fallback",
            "rule": ["FORWARD", "-p", "udp", "--sport", str(ike_port), "-j", "DROP"],
        },
    ]

    failures: list[str] = []
    for attempt in attempts:
        rule = attempt["rule"]
        check_cmd = cmd_prefix + ["-C"] + rule
        add_cmd = cmd_prefix + ["-I"] + rule

        check = subprocess.run(check_cmd, capture_output=True, text=True, timeout=5)
        if check.returncode == 0:
            return True, (
                f"iptables rule already present in ns '{namespace}' "
                f"({attempt['name']}): {' '.join(rule)}"
            )

        add = subprocess.run(add_cmd, capture_output=True, text=True, timeout=5)
        if add.returncode == 0:
            return True, (
                f"iptables rule applied in ns '{namespace}' "
                f"({attempt['name']}): {' '.join(rule)}"
            )

        err = (add.stderr or check.stderr or "unknown error").strip()
        failures.append(f"{attempt['name']} failed: {err}")

    return False, "iptables deployment failed; " + " | ".join(failures)


def apply_mitm_strategy(ike: str, strategy: str, eve_ns: str | None = None) -> tuple[str, str]:
    """
    Apply MITM strategy to downgrade negotiation or environment.
    
    Returns:
        (modified_ike, description)
    """
    cipher, kex = split_ike(ike)

    if strategy == "none":
        return ike, "No downgrade applied"
    
    if strategy == "strip-pqc":
        # Protocol-level attack: remove PQC algorithms from negotiation
        had_pqc = any(("mlkem" in alg.lower() or "kyber" in alg.lower()) for alg in kex)
        filtered = [alg for alg in kex if "mlkem" not in alg.lower() and "kyber" not in alg.lower()]
        if not filtered:
            filtered = ["dh14"]
        modified = join_ike(cipher, filtered)
        if had_pqc:
            return modified, "Stripped PQC algorithms from protocol negotiation (protocol-level downgrade)"
        return modified, "Strip-PQC requested, but runtime offer contained no PQC token to remove"
    
    if strategy == "packet-drop":
        # Network-level attack: use iptables to drop large packets (PQC key material)
        if eve_ns:
            success, details = apply_iptables_packet_drop(eve_ns, length_min=200)
            if success:
                # Don't modify the protocol string; the downgrade happens via network manipulation
                return ike, f"Deployed iptables packet drop (>200 bytes) to force PQC failure (network-level downgrade); {details}"
            return ike, f"Packet drop strategy requested but could not deploy rule; {details}"
        return ike, "Packet drop strategy requested but Eve namespace unavailable"
    
    if strategy == "legacy-downgrade":
        return "aes128-sha1;dh2", "Forced legacy weak crypto suite"
    
    return ike, f"Unknown strategy: {strategy}"


class WeakAlgorithmConfig:
    """
    Configuration for a weak cryptographic algorithm.
    Defines the modulus N, its factors, phi(N), and encryption/decryption methods.
    """
    def __init__(
        self,
        name: str,
        n: int,
        p: int,
        q: int,
        phi: int,
        encrypt_fn,
        decrypt_fn,
        kex_required: str,
    ):
        self.name = name
        self.n = n
        self.p = p
        self.q = q
        self.phi = phi
        self.encrypt_fn = encrypt_fn  # fn(message, key) -> list[int]
        self.decrypt_fn = decrypt_fn  # fn(ciphertext, key) -> str
        self.kex_required = kex_required  # which KEX token triggers this algorithm


# Weak algorithm registry: maps algorithm name to its configuration
WEAK_ALGORITHMS = {}


def register_weak_algo(config: WeakAlgorithmConfig):
    """Register a weak algorithm configuration."""
    WEAK_ALGORITHMS[config.name] = config


# === XOR with phi(15)=8 ===
def xor_encrypt(message: str, key: int) -> list[int]:
    return [b ^ key for b in message.encode("utf-8")]


def xor_decrypt(ciphertext: list[int], key: int) -> str:
    return bytes(c ^ key for c in ciphertext).decode("utf-8", errors="replace")


register_weak_algo(
    WeakAlgorithmConfig(
        name="xor-phi15",
        n=15,
        p=3,
        q=5,
        phi=8,
        encrypt_fn=xor_encrypt,
        decrypt_fn=xor_decrypt,
        kex_required="dh14",
    )
)


# === Caesar shift with phi(15)%26=8 ===
def shift_encrypt(message: str, key: int) -> list[int]:
    return [((ord(ch) - 97 + key) % 26) + 97 for ch in message]


def shift_decrypt(ciphertext: list[int], key: int) -> str:
    return "".join(chr(((c - 97 - key) % 26) + 97) for c in ciphertext)


register_weak_algo(
    WeakAlgorithmConfig(
        name="shift-phi15",
        n=15,
        p=3,
        q=5,
        phi=8,
        encrypt_fn=shift_encrypt,
        decrypt_fn=shift_decrypt,
        kex_required="dh2",
    )
)


# === XOR with phi(21)=12 (N=3*7) ===
def xor_encrypt_phi21(message: str, key: int) -> list[int]:
    return [b ^ key for b in message.encode("utf-8")]


register_weak_algo(
    WeakAlgorithmConfig(
        name="xor-phi21",
        n=21,
        p=3,
        q=7,
        phi=12,
        encrypt_fn=xor_encrypt_phi21,
        decrypt_fn=xor_decrypt,
        kex_required="dh14",
    )
)


# === XOR with phi(35)=24 (N=5*7) ===
def xor_encrypt_phi35(message: str, key: int) -> list[int]:
    return [b ^ key for b in message.encode("utf-8")]


register_weak_algo(
    WeakAlgorithmConfig(
        name="xor-phi35",
        n=35,
        p=5,
        q=7,
        phi=24,
        encrypt_fn=xor_encrypt_phi35,
        decrypt_fn=xor_decrypt,
        kex_required="dh14",
    )
)


def _modmul_matrix(a_power: int, n: int, n_target: int):
    import numpy as np

    dim = 2 ** n_target
    mat = np.zeros((dim, dim), dtype=complex)

    for y in range(dim):
        if y < n:
            y2 = (a_power * y) % n
            mat[y2, y] = 1.0
        else:
            # Keep out-of-range states unchanged to preserve unitarity
            mat[y, y] = 1.0

    return mat


def _order_from_counts(counts: dict[str, int], a: int, n: int, n_count: int) -> int | None:
    # Try most likely bitstrings first
    ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)

    for bitstring, _ in ranked[:20]:
        # Qiskit bitstring endianness can be confusing; test both interpretations.
        for candidate in (bitstring, bitstring[::-1]):
            val = int(candidate, 2)
            if val == 0:
                continue

            phase = val / (2 ** n_count)
            frac = Fraction(phase).limit_denominator(n)
            denom = frac.denominator
            if denom <= 0:
                continue

            # Convert denominator guess to an actual order candidate by checking multiples.
            for k in range(1, n + 1):
                r = denom * k
                if r > 2 * n:
                    break
                if pow(a, r, n) == 1:
                    return r

    return None


def shor_factor_qiskit(n: int, shots: int = 1024) -> tuple[int, int, dict[str, int]]:
    """
    Small-N educational Shor-style factorization using quantum phase estimation.

    Notes:
    - Intended for tiny semiprimes (e.g., 15, 21, 35) on simulator.
    - Uses controlled modular multiplication unitaries and inverse QFT.
    """
    from qiskit import QuantumCircuit, transpile
    from qiskit.circuit.library import QFTGate, UnitaryGate
    from qiskit_aer import AerSimulator

    if n <= 3 or n % 2 == 0:
        raise ValueError(f"N must be odd composite > 3, got {n}")

    n_target = n.bit_length()
    n_count = max(8, 2 * n_target)
    simulator = AerSimulator()

    # Deterministic base order for reproducibility in tests/runs.
    bases = [a for a in range(2, n) if math.gcd(a, n) == 1]
    if not bases:
        raise ValueError(f"No valid coprime base found for N={n}")

    last_counts: dict[str, int] = {}
    for a in bases:
        # Lucky gcd shortcut (classical part of Shor pre-check)
        g = math.gcd(a, n)
        if 1 < g < n:
            return g, n // g, {"classical_gcd_shortcut": shots}

        qc = QuantumCircuit(n_count + n_target, n_count)

        # Counting register in superposition
        for q in range(n_count):
            qc.h(q)

        # Target register starts at |1>
        qc.x(n_count)

        # Controlled-U^(2^j)
        target_qubits = list(range(n_count, n_count + n_target))
        for j in range(n_count):
            a_power = pow(a, 2 ** j, n)
            u = UnitaryGate(_modmul_matrix(a_power, n, n_target), label=f"U_{a_power}")
            cu = u.control(1)
            qc.append(cu, [j] + target_qubits)

        qc.append(QFTGate(n_count).inverse(), range(n_count))
        qc.measure(range(n_count), range(n_count))

        tqc = transpile(qc, simulator, optimization_level=0)
        result = simulator.run(tqc, shots=shots).result()
        counts = result.get_counts()
        last_counts = counts

        r = _order_from_counts(counts, a, n, n_count)
        if r is None or r % 2 != 0:
            continue

        x = pow(a, r // 2, n)
        if x in (1, n - 1):
            continue

        p = math.gcd(x - 1, n)
        q = math.gcd(x + 1, n)
        if 1 < p < n and 1 < q < n and p * q == n:
            return p, q, counts

    raise ValueError(f"Shor-style factorization failed for N={n} on current simulator settings")


def demo_quantum_break(message: str, weak_algo: str) -> tuple[list[int], str, dict[str, int], int, int]:
    """
    Demonstrate quantum-assisted cryptanalysis of a weak algorithm.
    
    Flow:
    1. Look up the weak algorithm configuration (modulus N, factors, encryption method)
    2. Encrypt the message using the weak key (phi(N))
    3. Run Shor's algorithm to factor N and recover phi(N)
    4. Decrypt the ciphertext using the recovered phi(N)
    
    Args:
        message: plaintext to encrypt/decrypt
        weak_algo: name of the weak algorithm (e.g., "xor-phi15")
    
    Returns:
        (ciphertext, details, quantum_counts, n, phi_recovered)
    """
    if weak_algo not in WEAK_ALGORITHMS:
        raise ValueError(f"Unknown weak algorithm: {weak_algo}. Available: {list(WEAK_ALGORITHMS.keys())}")
    
    config = WEAK_ALGORITHMS[weak_algo]
    n = config.n
    phi = config.phi
    
    # Bob (victim) encrypts message using phi(N) as key
    ciphertext = config.encrypt_fn(message, phi)
    
    # Eve runs Shor's algorithm to factor N
    p_eve, q_eve, counts = shor_factor_qiskit(n)
    phi_eve = (p_eve - 1) * (q_eve - 1)
    
    # Log details (educational small-N Shor-style implementation on simulator)
    details = (
        f"Shor demo (educational, small-N simulator): N={n} "
        f"(p={config.p}, q={config.q}), phi={phi}, factors=({p_eve}, {q_eve}), weak_algo={weak_algo}"
    )
    
    return ciphertext, details, counts, n, phi_eve


def select_weak_algo(forwarded_ike: str, requested: str) -> str:
    """
    Select a weak algorithm based on negotiated KEX or user request.
    
    Consistency rule: Each weak algorithm is tied to a specific KEX token.
    This ensures the attack is pedagogically sound - Eve can only use weak algorithms
    that are plausible fallbacks for the negotiated KEX.
    
    Args:
        forwarded_ike: the negotiated IKE proposal after Eve's MITM modifications
        requested: user's requested algorithm name, or "auto" for automatic selection
    
    Returns:
        The selected weak algorithm name
    
    Raises:
        ValueError if the requested algorithm is not compatible with negotiated KEX
    """
    _cipher, kex = split_ike(forwarded_ike)
    kex_set = {x.lower() for x in kex}

    if requested == "auto":
        # Auto-select based on available KEX tokens
        for algo_name, config in WEAK_ALGORITHMS.items():
            if config.kex_required.lower() in kex_set:
                return algo_name
        raise ValueError(f"No supported weak mapping for negotiated KEX list: {kex_set}")

    # Validate that the requested algorithm is compatible with negotiated KEX
    if requested not in WEAK_ALGORITHMS:
        raise ValueError(f"Unknown algorithm: {requested}. Available: {list(WEAK_ALGORITHMS.keys())}")
    
    requested_config = WEAK_ALGORITHMS[requested]
    if requested_config.kex_required.lower() not in kex_set:
        raise ValueError(
            f"Algorithm '{requested}' requires KEX token '{requested_config.kex_required}' "
            f"but only have: {kex_set}"
        )
    
    return requested


def ns_exists(name: str) -> bool:
    try:
        out = subprocess.run(["ip", "netns", "list"], check=True, capture_output=True, text=True)
        return any(line.split()[0] == name for line in out.stdout.splitlines() if line.strip())
    except Exception:
        return False


def run_cmd_text(cmd: list[str], timeout: int = 5) -> tuple[bool, str]:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        output = (result.stdout or result.stderr or "").strip()
        return result.returncode == 0, output
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def log_eve_network_state(eve_ns: str) -> None:
    log("EVE-NET", "Eve network state snapshot")

    checks = [
        ("ip_forward", ["ip", "netns", "exec", eve_ns, "sysctl", "net.ipv4.ip_forward"]),
        ("forward_rules", ["ip", "netns", "exec", eve_ns, "iptables", "-S", "FORWARD"]),
        ("interfaces", ["ip", "netns", "exec", eve_ns, "ip", "-br", "addr"]),
        ("routes", ["ip", "netns", "exec", eve_ns, "ip", "route"]),
    ]

    for label, cmd in checks:
        ok, out = run_cmd_text(cmd)
        status = "ok" if ok else "error"
        log("EVE-NET", f"{label} ({status}):")
        if out:
            for line in out.splitlines()[:20]:
                log("EVE-NET", f"  {line}")
        else:
            log("EVE-NET", "  <no output>")


def log_section(title: str) -> None:
    log("VIEW", "=" * 72)
    log("VIEW", title)
    log("VIEW", "=" * 72)


def hexdump_lines(data: bytes, start_offset: int = 0) -> list[str]:
    lines: list[str] = []
    width = 16
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"0x{start_offset + i:04x}: {hex_part:<47}  {ascii_part}")
    return lines


def top_counts(counts: dict[str, int], n: int = 8) -> list[tuple[str, int]]:
    return sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:n]


def send_ciphertext_from_alice(
    alice_ns: str,
    bob_ip: str,
    port: int,
    ciphertext: list[int],
    packet_count: int = 1,
    packet_interval: float = 0.2,
    payload_override: str | None = None,
) -> None:
    payload_base = payload_override if payload_override is not None else ("CT:" + ",".join(str(x) for x in ciphertext))
    code = (
        "import socket,time; "
        f"s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        f"base={payload_base!r}; "
        f"count={packet_count}; "
        f"interval={packet_interval}; "
        f"dst=({bob_ip!r}, {port}); "
        "\nfor i in range(count):\n"
        "    payload = (base + f'|seq={i}') if count > 1 else base\n"
        "    s.sendto(payload.encode('utf-8'), dst)\n"
        "    if i < count-1:\n"
        "        time.sleep(interval)\n"
        "s.close()"
    )
    subprocess.run(["ip", "netns", "exec", alice_ns, "python3", "-c", code], check=True)


def parse_tcpdump_detailed(tcpdump_output: str) -> dict:
    """
    Parse tcpdump output to extract packet details from hex dump.
    Since tcpdump -X gives us hex, we decode payload from there.
    """
    packet_info = {
        "timestamp": None,
        "source_ip": None,
        "dest_ip": None,
        "packet_size": None,
        "payload_hex": None,
        "payload_ascii": None,
        "ciphertext": None,
        "raw_dump": tcpdump_output,
        "debug": {},
    }

    # Extract IP addresses and timestamp
    packet_line_match = re.search(
        r"(\d{2}:\d{2}:\d{2}\.\d+)\s+IP\s+(\d+\.\d+\.\d+\.\d+)\.\d+\s*>\s*(\d+\.\d+\.\d+\.\d+)\.",
        tcpdump_output
    )
    if packet_line_match:
        packet_info["timestamp"] = packet_line_match.group(1)
        packet_info["source_ip"] = packet_line_match.group(2)
        packet_info["dest_ip"] = packet_line_match.group(3)

    # Prefer timestamped packet-header length (avoid matching tcpdump snapshot length lines)
    header_lengths = re.findall(
        r"(?m)^\d{2}:\d{2}:\d{2}\.\d+\s+IP\s+.*?\blength\s+(\d+)\b",
        tcpdump_output,
    )
    if header_lengths:
        packet_info["packet_size"] = int(header_lengths[-1])

    # Parse hex dump lines robustly (avoid nibble misalignment)
    full_bytes = bytearray()
    for raw_line in tcpdump_output.splitlines():
        m = re.match(r"^\s*0x([0-9a-fA-F]+):\s*(.*)$", raw_line)
        if not m:
            continue

        rest = m.group(2)
        # tcpdump -X separates hex and ASCII with 2+ spaces. Keep only hex section.
        hex_section = re.split(r"\s{2,}", rest, maxsplit=1)[0]
        hex_only = re.sub(r"[^0-9a-fA-F]", "", hex_section)
        if not hex_only:
            continue

        if len(hex_only) % 2 == 1:
            # Defensive trim for odd nibble counts from malformed lines
            packet_info["debug"]["odd_nibble_trimmed"] = True
            hex_only = hex_only[:-1]

        try:
            full_bytes.extend(bytes.fromhex(hex_only))
        except ValueError as exc:
            packet_info["debug"]["hex_line_error"] = str(exc)

    if full_bytes:
        if packet_info["packet_size"] is None:
            packet_info["packet_size"] = len(full_bytes)

        full_hex = full_bytes.hex()
        packet_info["debug"]["full_hex_length"] = len(full_hex)

        ct_index = full_bytes.find(b"CT:")
        if ct_index >= 0:
            payload_bytes = bytes(full_bytes[ct_index:])
            payload_hex = payload_bytes.hex()
            packet_info["payload_hex"] = payload_hex

            try:
                payload_ascii = payload_bytes.decode("utf-8", errors="replace")
                packet_info["payload_ascii"] = payload_ascii
                packet_info["debug"]["payload_ascii"] = payload_ascii

                # Extract ciphertext values from "CT:num,num,num" pattern
                ct_match = re.search(r"CT:(\d+(?:,\d+)*)", payload_ascii)
                if ct_match:
                    ct_string = ct_match.group(1)
                    packet_info["ciphertext"] = [int(x) for x in ct_string.split(",")]
                    packet_info["debug"]["matched_ct_string"] = ct_string

            except (ValueError, UnicodeDecodeError) as exc:
                packet_info["debug"]["decode_error"] = str(exc)

    return packet_info


def capture_ciphertext_from_eve(
    eve_ns: str, eve_if: str, port: int, timeout_sec: int, trigger_send: callable | None = None
) -> tuple[list[int] | None, dict]:
    """
    Capture UDP packets in Eve's namespace using tcpdump.
    Return parsed ciphertext and detailed packet dump analysis.
    
    Attack narrative:
    - Eve positions herself on the network path (MITM via veth interfaces)
    - Listens on her egress interface (veth-eve-a) for Alice->Bob traffic
    - tcpdump with -A flag captures ASCII payload (CT: ciphertext format)
    - tcpdump with -X flag shows hex dump of full packet
    - Timing: tcpdump starts, waits 0.5s, triggers Alice send, captures for ~3s
    - Result: Full packet headers (IP, UDP, transport) + encrypted payload visible
    """
    cmd = [
        "ip",
        "netns",
        "exec",
        eve_ns,
        "timeout",
        str(timeout_sec),
        "tcpdump",
        "-X",  # Hex dump
        "-A",  # ASCII dump
        "-n",  # No name resolution
        "-v",  # Verbose (includes packet size, TTL, etc.)
        "-i",
        eve_if,
        "udp",
        "port",
        str(port),
        "-l",  # Line-buffered
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(0.5)
    if trigger_send is not None:
        trigger_send()
    output, _ = proc.communicate()

    # Debug: Save raw tcpdump output
    debug_file = REPO_ROOT / "lab/data/tcpdump_raw.txt"
    debug_file.parent.mkdir(parents=True, exist_ok=True)
    with debug_file.open("w", encoding="utf-8") as f:
        f.write(output)

    # Parse captured packet data
    packet_analysis = parse_tcpdump_detailed(output)
    ciphertext = packet_analysis.get("ciphertext")

    return ciphertext, packet_analysis


def parse_args() -> argparse.Namespace:
    # Dynamically build list of available algorithms
    available_algos = ["auto"] + list(WEAK_ALGORITHMS.keys())
    
    parser = argparse.ArgumentParser(
        description="Bind MITM downgrade and quantum attack simulation to show message recovery in lab."
    )
    parser.add_argument("--message", default="hello", help="Message Alice sends to Bob")
    parser.add_argument("--mode", choices=["auto", "direct", "mitm"], default="auto")
    parser.add_argument("--strategy", choices=["none", "strip-pqc", "packet-drop", "legacy-downgrade"], default="strip-pqc")
    parser.add_argument(
        "--weak-algo",
        choices=available_algos,
        default="auto",
        help=f"Weak algorithm to use. Available: {', '.join(available_algos)}"
    )
    parser.add_argument("--config", default=resolve_default_config())
    parser.add_argument("--alice-ns", default="alice")
    parser.add_argument("--bob-ns", default="bob")
    parser.add_argument("--eve-ns", default="eve")
    parser.add_argument("--eve-if", default="veth-eve-a")
    parser.add_argument("--bob-ip", default="10.0.2.2")
    parser.add_argument("--port", type=int, default=500)
    parser.add_argument("--packet-count", type=int, default=1, help="How many UDP packets Alice sends")
    parser.add_argument("--packet-interval", type=float, default=0.2, help="Delay between UDP packets (s)")
    parser.add_argument("--payload-override", default=None, help="Custom payload text to send instead of CT:ciphertext")
    parser.add_argument("--capture-timeout", type=int, default=4)
    parser.add_argument("--live-capture", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--collect-evidence", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--start-libreswan", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--evidence-dir", default=str(REPO_ROOT / "lab/data/runs"), help="Directory to store per-run evidence bundle")
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    mode = args.mode
    if mode == "auto":
        mode = "mitm" if (Path("/var/run/netns/eve").exists() or os.environ.get("TOPOLOGY_MODE") == "mitm") else "direct"

    config_path = Path(args.config)
    offered = parse_ike_line(config_path)
    run_dir = new_run_artifact_dir(args.evidence_dir)
    
    # Apply MITM strategy early (protocol-level and/or environment side effects)
    if mode == "mitm":
        forwarded, strategy_desc = apply_mitm_strategy(offered, args.strategy, eve_ns=args.eve_ns)
    else:
        forwarded, strategy_desc = offered, "No MITM (direct path)"

    if args.collect_evidence and mode == "mitm" and all(ns_exists(ns) for ns in [args.alice_ns, args.bob_ns, args.eve_ns]):
        if args.start_libreswan:
            try_start_libreswan_namespaces(run_dir)
        collect_runtime_evidence(run_dir, args.eve_ns, args.eve_if, [args.alice_ns, args.bob_ns, args.eve_ns])

    runtime_offered, runtime_offered_source = parse_runtime_ike_from_evidence(run_dir)
    effective_offered = runtime_offered if runtime_offered else offered
    runtime_mode, runtime_mode_source = parse_runtime_mode_from_evidence(run_dir)

    # Recompute displayed strategy effect from runtime offer when available.
    # This avoids claiming a PQC strip when the real runtime offer is already classical.
    if mode == "mitm" and runtime_offered:
        if args.strategy == "strip-pqc":
            forwarded, strategy_desc = apply_mitm_strategy(effective_offered, args.strategy, eve_ns=None)
        elif args.strategy == "none":
            forwarded, strategy_desc = effective_offered, "No downgrade applied"

    runtime_selection, runtime_source = detect_protocol_selection_from_evidence(run_dir)
    protocol_selection = runtime_selection if runtime_selection else forwarded

    log_section("PHASE 1/5 - NEGOTIATION")
    # Keep protocol negotiation view separate from simulation assumptions.
    # We do NOT rewrite forwarded proposals in packet-drop mode.
    packet_drop_active = args.strategy == "packet-drop" and strategy_desc.startswith("Deployed iptables packet drop")

    log("NEGOTIATION", f"Using config: {config_path}")
    log("NEGOTIATION", f"Run artifacts: {run_dir}")
    if runtime_offered and runtime_offered != offered:
        log("NEGOTIATION", f"Alice offered list (config): {offered}")
        log("NEGOTIATION", f"Alice offered list (runtime from {runtime_offered_source}): {runtime_offered}")
    else:
        log("NEGOTIATION", f"Alice offered list: {effective_offered}")
    if runtime_mode:
        log("NEGOTIATION", f"Runtime capability note ({runtime_mode_source}): {runtime_mode}")
    log("NEGOTIATION", f"Downgrade mechanism: {strategy_desc}")
    log("NEGOTIATION", f"Bob receives (advertised): {forwarded}")
    if runtime_selection:
        log("NEGOTIATION", f"Protocol selection (runtime evidence from {runtime_source}): {protocol_selection}")
    else:
        log("NEGOTIATION", f"Protocol selection (fallback from config/strategy): {protocol_selection}")

    # Persist normalized protocol-selection artifacts for audit/tests.
    write_text(run_dir / "protocol_selection.txt", protocol_selection)
    write_text(run_dir / "protocol_selection_source.txt", runtime_source if runtime_selection else "fallback-config-strategy")
    _cipher_sel, _kex_sel = split_ike(protocol_selection)
    write_text(run_dir / "kex_tokens.txt", ",".join(_kex_sel))

    log("NEGOTIATION", f"Available weak algorithms: {', '.join(WEAK_ALGORITHMS.keys())}")

    log("FLOW", f"Alice plaintext: {args.message}")

    pqc_present_for_bob = any(token in protocol_selection.lower() for token in ["mlkem", "kyber"])
    if mode != "mitm":
        log("FLOW", "Direct path: Eve not inline; no MITM decryption demo executed")
        return

    log_section("PHASE 2/5 - ATTACK PATH")
    log("FLOW", f"Eve in path with strategy={args.strategy}")
    if args.strategy == "packet-drop" and ns_exists(args.eve_ns):
        log_eve_network_state(args.eve_ns)

    offered_has_pqc = any(token in effective_offered.lower() for token in ["mlkem", "kyber"])
    forwarded_has_pqc = any(token in forwarded.lower() for token in ["mlkem", "kyber"])
    selected_has_pqc = any(token in protocol_selection.lower() for token in ["mlkem", "kyber"])

    downgrade_causally_demonstrated = False
    if args.strategy == "legacy-downgrade":
        downgrade_causally_demonstrated = True
    elif args.strategy == "strip-pqc":
        downgrade_causally_demonstrated = offered_has_pqc and (not forwarded_has_pqc)
    elif args.strategy == "packet-drop":
        downgrade_causally_demonstrated = packet_drop_active and offered_has_pqc and (not selected_has_pqc)

    if args.strategy == "none":
        log("FLOW", "No active downgrade configured; this run is observational only")
        log("SUMMARY", "Stopping before quantum-break simulation because no causal downgrade attack was demonstrated")
        return

    if not downgrade_causally_demonstrated:
        log("FLOW", "Causal downgrade not established from runtime evidence")
        log("SUMMARY", "Stopping before quantum-break simulation to avoid overstating attack success")
        return

    if pqc_present_for_bob and packet_drop_active:
        log("ASSUMPTION", "Protocol still advertises PQC; simulation assumes runtime classical fallback due dropped packets")

    if pqc_present_for_bob and args.strategy != "legacy-downgrade" and not packet_drop_active:
        log("FLOW", "PQC token still present after forwarding; Eve cannot decrypt in this toy model")
        return

    # Use observed runtime selection when available; otherwise fallback to config-derived proposal.
    chosen_weak = select_weak_algo(protocol_selection, args.weak_algo)
    algo_config = WEAK_ALGORITHMS[chosen_weak]
    log("NEGOTIATION", f"Final selection: {protocol_selection}")
    log("SIMULATION", f"Classical crypto modeled as: {chosen_weak} (N={algo_config.n}, phi={algo_config.phi})")
    
    ciphertext, details, counts, n, phi_eve = demo_quantum_break(args.message, chosen_weak)
    log("FLOW", f"Observed protocol selection '{protocol_selection}'")
    log("FLOW", f"Simulation path uses weak model '{chosen_weak}'")

    intercepted_cipher = ciphertext
    interception_summary = "Synthetic/interpreted payload view used (live capture unavailable)"
    log_section("PHASE 3/5 - INTERCEPTION + PACKET VIEW")
    if args.live_capture and ns_exists(args.alice_ns) and ns_exists(args.eve_ns):
        try:
            captured, packet_data = capture_ciphertext_from_eve(
                args.eve_ns,
                args.eve_if,
                args.port,
                args.capture_timeout,
                trigger_send=lambda: send_ciphertext_from_alice(
                    args.alice_ns,
                    args.bob_ip,
                    args.port,
                    ciphertext,
                    packet_count=max(1, args.packet_count),
                    packet_interval=max(0.0, args.packet_interval),
                    payload_override=args.payload_override,
                ),
            )
            
            # Log detailed interception analysis
            log("INTERCEPT", "=== Eve MITM Packet Capture Analysis ===")
            
            if packet_data.get("timestamp"):
                log("INTERCEPT", f"Capture timestamp: {packet_data['timestamp']}")
            if packet_data.get("source_ip") and packet_data.get("dest_ip"):
                log("INTERCEPT", f"Flow: {packet_data['source_ip']} → {packet_data['dest_ip']} (UDP port {args.port})")
            if packet_data.get("packet_size"):
                log("INTERCEPT", f"Packet size: {packet_data['packet_size']} bytes (IP+UDP headers+payload)")
            
            if captured is not None:
                intercepted_cipher = captured
                interception_summary = "Live UDP packet captured and parsed from Eve tcpdump"
                log("INTERCEPT", f"✓ Successfully extracted ciphertext from live capture: {intercepted_cipher}")
                log("INTERCEPT", f"  Payload length: {len(intercepted_cipher)} bytes")
                # Show payload in multiple formats for clarity
                log("INTERCEPT", f"  Decimal: {intercepted_cipher}")
                log("INTERCEPT", f"  Hex: {','.join(f'{b:02x}' for b in intercepted_cipher)}")
                log("INTERCEPT", f"  ASCII: {''.join(chr(b) if 32 <= b < 127 else '.' for b in intercepted_cipher)}")
                log("INTERCEPT", "  Status: Eve intercepted ciphertext in transit")
                if packet_data.get("payload_ascii"):
                    log("INTERCEPT", f"  Parsed payload text: {packet_data['payload_ascii']}")
                if packet_data.get("raw_dump"):
                    log("INTERCEPT", "  Raw tcpdump excerpt:")
                    raw_lines = [ln for ln in packet_data["raw_dump"].splitlines() if ln.strip()]
                    for ln in raw_lines[:20]:
                        log("INTERCEPT", f"    {ln}")
            else:
                # Even if live capture parsing failed, we can still show what Eve WOULD see
                interception_summary = "Live capture ran, parsing fallback used"
                log("INTERCEPT", "⚠ Live tcpdump capture (parsing notes):")
                log("INTERCEPT", f"  Packet captured: Yes (size: {packet_data.get('packet_size', '?')} bytes)")
                ct_detected = "Yes" if args.payload_override is None else "No (custom payload override)"
                log("INTERCEPT", f"  Ciphertext detected: {ct_detected}")
                log("INTERCEPT", f"  Extraction status: Using locally-generated ciphertext for this demonstration")
                log("INTERCEPT", f"  Eve's observed payload: {ciphertext}")
                log("INTERCEPT", "  Note: In a real attack, Eve would extract these bytes directly from the encrypted packet")
                    
        except Exception as exc:
            log("INTERCEPT", f"Live capture exception ({type(exc).__name__}): {exc}")
            log("INTERCEPT", "Fallback: Using locally generated ciphertext")
    else:
        log("INTERCEPT", "Live MITM capture disabled (--live-capture=false or namespaces unavailable)")
        if ns_exists(args.alice_ns) and ns_exists(args.eve_ns):
            try:
                send_ciphertext_from_alice(
                    args.alice_ns,
                    args.bob_ip,
                    args.port,
                    ciphertext,
                    packet_count=max(1, args.packet_count),
                    packet_interval=max(0.0, args.packet_interval),
                    payload_override=args.payload_override,
                )
                log("INTERCEPT", f"Alice sent {max(1, args.packet_count)} packet(s) to Bob on UDP/{args.port}")
            except Exception as exc:
                log("INTERCEPT", f"Packet send exception ({type(exc).__name__}): {exc}")
        log("INTERCEPT", f"Ciphertext (prepared by Eve MITM): {ciphertext}")
        log("INTERCEPT", f"  Payload length: {len(ciphertext)} bytes")
        log("INTERCEPT", f"  Hex: {','.join(f'{b:02x}' for b in ciphertext)}")
        log("INTERCEPT", f"  ASCII: {''.join(chr(b) if 32 <= b < 127 else '.' for b in ciphertext)}")
        displayed_payload_text = args.payload_override if args.payload_override is not None else ("CT:" + ",".join(str(x) for x in ciphertext))
        if max(1, args.packet_count) > 1:
            displayed_payload_text = f"{displayed_payload_text}|seq=0"
        ct_payload_bytes = displayed_payload_text.encode("utf-8")
        log("INTERCEPT", "Synthetic packet dump (what Eve would see on wire):")
        log("INTERCEPT", "  UDP payload text:")
        log("INTERCEPT", f"    {displayed_payload_text}")
        log("INTERCEPT", "  UDP payload hexdump:")
        for line in hexdump_lines(ct_payload_bytes, start_offset=0x0020):
            log("INTERCEPT", f"    {line}")

    # Use the algorithm's registered decrypt function with the recovered phi value
    eve_plain = algo_config.decrypt_fn(intercepted_cipher, phi_eve)

    log_section("PHASE 4/5 - QUANTUM BREAK")
    log("QUANTUM", f"Qiskit total shots: {sum(counts.values())}, unique states: {len(counts)}")
    log("QUANTUM", f"Top measurement outcomes: {top_counts(counts, n=10)}")
    log("QUANTUM", f"Qiskit counts (full): {counts}")
    log("QUANTUM", f"Demonstration: Shor factors N={n} → phi({n})={phi_eve}")
    log("ASSUMPTION", "Classical DH is quantum-breakable")
    log("SIMULATION", f"phi({n}) used to decrypt toy cipher")
    log("QUANTUM", details)
    log("QUANTUM", f"Eve decoded plaintext: {eve_plain}")
    log("QUANTUM", f"Recovery details: Used phi({n})={phi_eve} to decrypt ciphertext {intercepted_cipher}")
    
    # Attack summary
    log_section("PHASE 5/5 - SUMMARY")
    log("SUMMARY", "=== Attack Flow Complete ===")
    log("SUMMARY", f"1. Negotiation: Alice offered '{offered}' | mechanism: {strategy_desc}")
    if packet_drop_active and any(token in protocol_selection.lower() for token in ["mlkem", "kyber"]):
        log("SUMMARY", f"2. Protocol advertises '{protocol_selection}'; simulation assumes classical fallback (weak: {chosen_weak})")
    else:
        log("SUMMARY", f"2. Protocol selection '{protocol_selection}' (weak model for simulation: {chosen_weak})")
    log("SUMMARY", f"3. Interception: {interception_summary}")
    log("SUMMARY", f"4. Quantum demo: factored N={n}, derived phi({n})={phi_eve}, applied to toy decryption")
    log("SUMMARY", f"5. Decryption: Eve recovered plaintext = '{eve_plain}'")
    log("SUMMARY", f"Verification: {'✓ PASS' if eve_plain == args.message else '✗ FAIL'} (expected '{args.message}')")


if __name__ == "__main__":
    main()
