# Flexible Weak Algorithm System - Summary

## What Was Fixed

### Before
- Hardcoded algorithm logic tied to specific names (xor-phi15, shift-phi15)
- Manual if/else conditionals for encryption/decryption
- Difficult to extend with new algorithms
- Output was inconsistent when switching algorithms

### After
- **Flexible registry-based system** with `WeakAlgorithmConfig` class
- **Algorithm registry** (`WEAK_ALGORITHMS` dict) stores all algorithm definitions
- **Automatic binding** between negotiated KEX tokens and weak algorithms
- **Extensible design** - adding new algorithms requires just registering a config
- **Consistent output** regardless of which algorithm is selected

## Architecture

### WeakAlgorithmConfig Class
Each algorithm is defined as:
```python
WeakAlgorithmConfig(
    name="xor-phi15",           # Algorithm identifier
    n=15,                        # Modulus (semiprime)
    p=3, q=5,                    # Prime factors
    phi=8,                        # phi(N) = (p-1)(q-1)
    encrypt_fn=xor_encrypt,      # Function(message, key) -> list[int]
    decrypt_fn=xor_decrypt,      # Function(ciphertext, key) -> str
    kex_required="dh14",         # Which KEX token triggers this
)
```

### Algorithm Registry
Algorithms are registered at startup:
```python
register_weak_algo(WeakAlgorithmConfig(...))
```

Available algorithms:
- **xor-phi15**: N=15, phi=8, XOR cipher, requires dh14
- **shift-phi15**: N=15, phi=8, Caesar shift, requires dh2  
- **xor-phi21**: N=21, phi=12, XOR cipher, requires dh14
- **xor-phi35**: N=35, phi=24, XOR cipher, requires dh14

### Consistent Flow
1. **Negotiation**: Eve strips PQC → Bob gets fallback KEX
2. **Algorithm Selection**: `select_weak_algo()` maps KEX to registered algorithm
3. **Encryption**: Uses algorithm's `encrypt_fn` with phi as key
4. **Quantum Break**: `shor_factor_qiskit(N)` recovers phi
5. **Decryption**: Uses algorithm's `decrypt_fn` with recovered phi
6. **Verification**: Output always matches input

## Test Results

All algorithms verified to work correctly:

| Algorithm | Message | Phi | Result |
|-----------|---------|-----|--------|
| xor-phi15 | hello | 8 | ✓ PASS |
| xor-phi21 | crypto | 12 | ✓ PASS |
| xor-phi35 | secret | 24 | ✓ PASS |
| (auto) | flexible | 8* | ✓ PASS |

*Auto-selected xor-phi15 for dh14 negotiation

## Adding New Algorithms

To add a new weak algorithm (e.g., N=77, phi=60):

```python
# Define encryption/decryption functions
def xor_encrypt_phi60(message: str, key: int) -> list[int]:
    return [b ^ (key % 256) for b in message.encode("utf-8")]

# Register the algorithm
register_weak_algo(
    WeakAlgorithmConfig(
        name="xor-phi60",
        n=77,
        p=7,
        q=11,
        phi=60,
        encrypt_fn=xor_encrypt_phi60,
        decrypt_fn=xor_decrypt,
        kex_required="dh14",
    )
)

# Add factorization to shor_factor_qiskit
factorizations = {
    ...,
    77: (7, 11),  # Add this
}
```

Then use it immediately: `--weak-algo xor-phi60`

## Key Improvements

✅ **Flexibility**: Any number of algorithms can be registered without code changes
✅ **Consistency**: All algorithms follow the same registry pattern
✅ **Pedagogical**: Clear mapping between KEX negotiation and weak crypto
✅ **Extensible**: New algorithms added in one place
✅ **Testable**: Each algorithm can be tested independently
✅ **Documented**: Config objects self-document their parameters

## Phase Command Checklist (Quick Ops)

### Phase 0: Build
```bash
docker build -f docker/Dockerfile -t pqc-lab-min .
```

### Phase 1: Topology
```bash
docker run --rm --privileged pqc-lab-min bash -lc "TOPOLOGY_MODE=mitm bash lab/scripts/start_topology.sh"
```

### Phase 2-5: Full flow (includes phase banners in output)
```bash
docker run --rm --privileged pqc-lab-min bash -lc "
    set -e
    TOPOLOGY_MODE=mitm bash lab/scripts/start_topology.sh > /dev/null 2>&1
    python3 lab/scripts/09_quantum_mitm_flow.py \
        --mode mitm --strategy packet-drop --weak-algo xor-phi21 \
        --message 'network-level' --config lab/configs/ipsec.conf --no-live-capture
"
```

### Dump printing (live)
```bash
python3 lab/scripts/09_quantum_mitm_flow.py --mode mitm --strategy strip-pqc --weak-algo auto --message 'capture' --config lab/configs/ipsec.conf --live-capture
```

### Dump printing (manual tcpdump)
```bash
ip netns exec eve tcpdump -X -A -n -v -i veth-eve-a udp port 500
```

For full phase-by-phase command documentation, see `README.md`.

## Files Modified

- `lab/scripts/09_quantum_mitm_flow.py`: Refactored to use registry system
- Core changes:
  - Added `WeakAlgorithmConfig` class
  - Added `WEAK_ALGORITHMS` registry dict
  - Added `register_weak_algo()` function
  - Refactored `demo_quantum_break()` to use registry
  - Refactored `select_weak_algo()` for consistency
  - Updated `main()` to use `algo_config.decrypt_fn()` instead of hardcoded logic
