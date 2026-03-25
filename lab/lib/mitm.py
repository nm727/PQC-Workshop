"""MITM strategy logic and IKE manipulation."""

from .network import run_cmd_text


def split_ike(ike: str) -> tuple[str, list[str]]:
    """Split IKE proposal into cipher and KEX list."""
    if ";" not in ike:
        return "unknown", [ike]
    parts = ike.split(";", 1)
    cipher = parts[0]
    kex_str = parts[1] if len(parts) > 1 else ""
    kex = [x.strip() for x in kex_str.split("+") if x.strip()]
    return cipher, kex


def join_ike(cipher: str, kex: list[str]) -> str:
    """Join cipher and KEX list into IKE proposal."""
    return f"{cipher};{'+'.join(kex)}" if kex else cipher


def apply_mitm_strategy(ike: str, strategy: str, eve_ns: str | None = None) -> tuple[str, str]:
    """
    Apply MITM strategy to IKE proposal.
    
    Strategies:
    - none: no modification
    - strip-pqc: remove mlkem/kyber from KEX
    - packet-drop: deploy iptables rules in eve_ns
    - legacy-downgrade: replace with old DH only
    """
    if strategy == "none":
        return ike, "No downgrade"
    
    if strategy == "legacy-downgrade":
        return "aes_gcm-sha2;dh2", "Replaced with legacy DH2-only"
    
    if strategy == "strip-pqc":
        cipher, kex = split_ike(ike)
        filtered_kex = [x for x in kex if "mlkem" not in x.lower() and "kyber" not in x.lower()]
        result = join_ike(cipher, filtered_kex)
        return result, f"Stripped PQC from KEX: {ike} → {result}"
    
    if strategy == "packet-drop":
        if eve_ns is None:
            return ike, "packet-drop: eve_ns not provided"
        
        from .network import apply_iptables_packet_drop
        success, msg = apply_iptables_packet_drop(eve_ns, length_min=200, ike_port=500)
        status = "Deployed iptables packet drop" if success else f"packet-drop failed: {msg}"
        return ike, status
    
    return ike, f"Unknown strategy: {strategy}"
