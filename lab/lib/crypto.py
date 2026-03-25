"""Weak cryptographic algorithms and Shor factorization."""

import math
from fractions import Fraction


class WeakAlgorithmConfig:
    """Configuration for a weak cryptographic algorithm."""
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
        self.encrypt_fn = encrypt_fn
        self.decrypt_fn = decrypt_fn
        self.kex_required = kex_required


WEAK_ALGORITHMS = {}


def register_weak_algo(config: WeakAlgorithmConfig) -> None:
    """Register a weak algorithm configuration."""
    WEAK_ALGORITHMS[config.name] = config


# === XOR with phi(15)=8 ===
def xor_encrypt(message: str, key: int) -> list[int]:
    return [b ^ key for b in message.encode("utf-8")]


def xor_decrypt(ciphertext: list[int], key: int) -> str:
    return bytes(c ^ key for c in ciphertext).decode("utf-8", errors="replace")


register_weak_algo(WeakAlgorithmConfig(
    name="xor-phi15", n=15, p=3, q=5, phi=8,
    encrypt_fn=xor_encrypt, decrypt_fn=xor_decrypt, kex_required="dh14",
))


# === Caesar shift with phi(15)%26=8 ===
def shift_encrypt(message: str, key: int) -> list[int]:
    return [((ord(ch) - 97 + key) % 26) + 97 for ch in message]


def shift_decrypt(ciphertext: list[int], key: int) -> str:
    return "".join(chr(((c - 97 - key) % 26) + 97) for c in ciphertext)


register_weak_algo(WeakAlgorithmConfig(
    name="shift-phi15", n=15, p=3, q=5, phi=8,
    encrypt_fn=shift_encrypt, decrypt_fn=shift_decrypt, kex_required="dh2",
))


# === XOR with phi(21)=12 (N=3*7) ===
def xor_encrypt_phi21(message: str, key: int) -> list[int]:
    return [b ^ key for b in message.encode("utf-8")]


register_weak_algo(WeakAlgorithmConfig(
    name="xor-phi21", n=21, p=3, q=7, phi=12,
    encrypt_fn=xor_encrypt_phi21, decrypt_fn=xor_decrypt, kex_required="dh14",
))


# === XOR with phi(35)=24 (N=5*7) ===
def xor_encrypt_phi35(message: str, key: int) -> list[int]:
    return [b ^ key for b in message.encode("utf-8")]


register_weak_algo(WeakAlgorithmConfig(
    name="xor-phi35", n=35, p=5, q=7, phi=24,
    encrypt_fn=xor_encrypt_phi35, decrypt_fn=xor_decrypt, kex_required="dh14",
))


def _modmul_matrix(a_power: int, n: int, n_target: int):
    """Generate controlled modular multiplication matrix for Shor."""
    import numpy as np
    dim = 2 ** n_target
    mat = np.zeros((dim, dim), dtype=complex)
    for y in range(dim):
        if y < n:
            y2 = (a_power * y) % n
            mat[y2, y] = 1.0
        else:
            mat[y, y] = 1.0
    return mat


def _order_from_counts(counts: dict[str, int], a: int, n: int, n_count: int) -> int | None:
    """Extract order estimate from Qiskit measurement counts."""
    ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    for bitstring, _ in ranked[:20]:
        for candidate in (bitstring, bitstring[::-1]):
            val = int(candidate, 2)
            if val == 0:
                continue
            phase = val / (2 ** n_count)
            frac = Fraction(phase).limit_denominator(n)
            denom = frac.denominator
            if denom <= 0:
                continue
            for k in range(1, n + 1):
                r = denom * k
                if r > 2 * n:
                    break
                if pow(a, r, n) == 1:
                    return r
    return None


def shor_factor_qiskit(n: int, shots: int = 1024) -> tuple[int, int, dict[str, int]]:
    """
    Educational Shor-style factorization using Qiskit phase estimation.
    
    For small semiprimes (15, 21, 35) on simulator only.
    Uses controlled modular multiplication unitaries and inverse QFT.
    """
    from qiskit import QuantumCircuit, transpile
    from qiskit.circuit.library import QFTGate, UnitaryGate
    from qiskit_aer import AerSimulator

    if n <= 3 or n % 2 == 0:
        raise ValueError(f"N must be odd composite > 3, got {n}")

    n_target = n.bit_length()
    n_count = max(8, 2 * n_target)
    simulator = AerSimulator()
    bases = [a for a in range(2, n) if math.gcd(a, n) == 1]
    
    if not bases:
        raise ValueError(f"No valid coprime base found for N={n}")

    for a in bases:
        g = math.gcd(a, n)
        if 1 < g < n:
            return g, n // g, {"classical_gcd_shortcut": shots}

        qc = QuantumCircuit(n_count + n_target, n_count)
        for q in range(n_count):
            qc.h(q)
        qc.x(n_count)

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

    raise ValueError(f"Shor-style factorization failed for N={n}")


def demo_quantum_break(message: str, weak_algo: str) -> tuple[list[int], str, dict[str, int], int, int]:
    """
    Demonstrate quantum-assisted cryptanalysis.
    
    Returns:
        (ciphertext, details, quantum_counts, n, phi_recovered)
    """
    if weak_algo not in WEAK_ALGORITHMS:
        raise ValueError(f"Unknown weak algorithm: {weak_algo}")
    
    config = WEAK_ALGORITHMS[weak_algo]
    n = config.n
    phi = config.phi
    
    ciphertext = config.encrypt_fn(message, phi)
    p_eve, q_eve, counts = shor_factor_qiskit(n)
    phi_eve = (p_eve - 1) * (q_eve - 1)
    
    details = (
        f"Shor demo (educational, small-N simulator): N={n} "
        f"(p={config.p}, q={config.q}), phi={phi}, factors=({p_eve}, {q_eve}), weak_algo={weak_algo}"
    )
    
    return ciphertext, details, counts, n, phi_eve


def select_weak_algo(forwarded_ike: str, requested: str) -> str:
    """
    Select weak algorithm based on negotiated KEX or user request.
    Each algorithm is tied to a specific KEX token for pedagogical consistency.
    """
    from .mitm import split_ike
    
    _cipher, kex = split_ike(forwarded_ike)
    kex_set = {x.lower() for x in kex}

    if requested == "auto":
        for algo_name, config in WEAK_ALGORITHMS.items():
            if config.kex_required.lower() in kex_set:
                return algo_name
        raise ValueError(f"No supported weak mapping for KEX: {kex_set}")

    if requested not in WEAK_ALGORITHMS:
        raise ValueError(f"Unknown algorithm: {requested}")
    
    requested_config = WEAK_ALGORITHMS[requested]
    if requested_config.kex_required.lower() not in kex_set:
        raise ValueError(
            f"Algorithm '{requested}' requires KEX '{requested_config.kex_required}' "
            f"but only have: {kex_set}"
        )
    
    return requested


def top_counts(counts: dict[str, int], n: int = 8) -> list[tuple[str, int]]:
    """Return top N measurement outcomes by frequency."""
    return sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:n]
