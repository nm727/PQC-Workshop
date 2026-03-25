# PQC Downgrade Attacks: Two Mechanisms

Eve can force a cryptographic downgrade to weak classical crypto through **two distinct mechanisms**:

## 1. Protocol-Level Downgrade (strip-pqc strategy)

### Attack Mechanism
Eve **intercepts and modifies the protocol negotiation** by removing PQC algorithm names.

In this repository, this path is modeled as an **educational protocol-level simulation** (not a claim that modern authenticated IKE transcripts are trivially editable in production deployments):
- Alice offers: `aes_gcm-sha2;dh14+mlkem768`
- Eve removes the PQC token (`mlkem768`)
- Bob receives: `aes_gcm-sha2;dh14` (classical only)

### Characteristics
- **Direct intervention**: Eve actively strips algorithm names from protocol messages
- **Immediate effect**: Both endpoints see a modified offer and negotiate downgraded crypto
- **Observable**: Bob's protocol state shows only classical crypto
- **Implementation**: Simple string manipulation of IKE proposal

### Usage
```bash
python3 lab/scripts/09_quantum_mitm_flow.py \
  --mode mitm \
  --strategy strip-pqc \
  --weak-algo auto \
  --message "test" \
  --config lab/configs/ipsec.conf
```

### Output
```
[NEGOTIATION] Downgrade mechanism: Stripped PQC algorithms from protocol negotiation
[NEGOTIATION] Bob receives: aes_gcm-sha2;dh14
[NEGOTIATION] Algorithm selection: forwarded KEX(s) map to 'xor-phi15' (N=15, phi=8)
[SUMMARY] Decryption: Eve recovered plaintext = 'test'
```

---

## 2. Network-Level Downgrade (packet-drop strategy)

### Attack Mechanism
Eve **manipulates network conditions** to make PQC exchanges fail:

```bash
ip netns exec eve iptables -A FORWARD \
  -m length --length 200:65535 \
  -j DROP
```

This rule drops all packets **200+ bytes**, which includes:
- PQC key material (typically 800-3072 bytes for MLKEM)
- PQC signatures (large post-quantum signatures)
- Large classical DH exchanges

### Characteristics
- **Indirect failure**: Eve doesn't modify protocol messages; she just drops large packets
- **Timeout-driven**: Endpoints timeout waiting for large messages, retry with fallback
- **More realistic**: Mirrors real-world network issues (MTU limits, filtering)
- **Observable**: Protocol may still list PQC, but negotiation fails at runtime
- **Harder to detect**: Could be mistaken for legitimate network problems

### How It Works
1. Alice attempts PQC key exchange (sends large MLKEM public key ~800 bytes)
2. Eve's iptables rule drops it (too large)
3. Timeout occurs; Alice retries without PQC (fallback to classical)
4. Bob also times out on PQC, falls back to classical
5. Both agree on classical crypto → Eve can now decrypt

### Usage
```bash
python3 lab/scripts/09_quantum_mitm_flow.py \
  --mode mitm \
  --strategy packet-drop \
  --weak-algo auto \
  --message "test" \
  --config lab/configs/ipsec.conf
```

### Network Configuration
```
[NEGOTIATION] Downgrade mechanism: Deployed iptables packet drop (>200 bytes)
[NEGOTIATION] Bob receives: aes_gcm-sha2;dh14+mlkem768
```
Note: Protocol still lists PQC, but network manipulation forces failure.

---

## Comparison

| Aspect | strip-pqc | packet-drop |
|--------|-----------|------------|
| **Attack Type** | Protocol manipulation | Network manipulation |
| **Detection** | Easy (protocol modified) | Hard (looks like network issue) |
| **Implementation** | String parsing | iptables rules |
| **Negotiation Message** | Doesn't list PQC | Lists PQC, fails at runtime |
| **Realism** | Less realistic | More realistic (mimics real network) |
| **Detectability** | Observable modification | Appears as network unreliability |
| **Works When** | Eve sees all protocol messages | Eve controls network path |

---

## Key Insight: Both Lead to Weak Crypto

Both mechanisms achieve the same goal: **force endpoints to negotiate classical, weak cryptography**. 

The difference is **how they get there**:
- **strip-pqc**: "I'm going to remove PQC from the offer"
- **packet-drop**: "I'm going to make PQC fail by dropping large packets"

Once negotiation is downgraded to classical crypto, Eve uses her weak algorithm registry to:
1. Recover the modulus N via Shor's algorithm
2. Decrypt the traffic with recovered φ(N)

---

## Real-World Implications

### Scenario 1: Passive MITM (Can See All Traffic)
Use **strip-pqc** - directly manipulate protocol messages

### Scenario 2: Active MITM (Can Filter Packets)
Use **packet-drop** - force failure via network manipulation

### Defense
- **PQC Hardening**: Retry with same PQC algorithm, not fallback
- **Explicit Negotiation**: Require PQC by default, fail closed if unavailable
- **IPsec Enforcement**: Use policy to mandate PQC (AES-GCM + PQC KEX required)

---

## Demo

Run both attacks to see the difference:

```bash
# Protocol-level: removes algorithm from negotiation
docker run --rm --privileged pqc-lab-min bash -lc "
  TOPOLOGY_MODE=mitm bash lab/scripts/start_topology.sh
  python3 lab/scripts/09_quantum_mitm_flow.py \
    --mode mitm --strategy strip-pqc \
    --weak-algo auto --message 'protocol' \
    --config lab/configs/ipsec.conf --no-live-capture
"

# Network-level: drops large packets, forces fallback
docker run --rm --privileged pqc-lab-min bash -lc "
  TOPOLOGY_MODE=mitm bash lab/scripts/start_topology.sh
  python3 lab/scripts/09_quantum_mitm_flow.py \
    --mode mitm --strategy packet-drop \
    --weak-algo auto --message 'network' \
    --config lab/configs/ipsec.conf --no-live-capture
"
```

Both achieve Eve's goal: decryption via weak crypto + Shor's algorithm factorization.
