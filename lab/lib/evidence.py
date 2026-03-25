"""Evidence collection and parsing from runtime artifacts."""

import subprocess
from pathlib import Path
from .network import run_cmd_text
from .logging import write_text


def new_run_artifact_dir(base_dir: str) -> Path:
    """Create a timestamped directory for run artifacts."""
    from datetime import datetime
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = Path(base_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def collect_runtime_evidence(run_dir: Path, eve_ns: str, eve_if: str, namespaces: list[str]) -> None:
    """Collect runtime artifacts from namespaces (best-effort)."""
    for ns in namespaces:
        ok, out = run_cmd_text(["ip", "netns", "exec", ns, "ipsec", "status"], timeout=8)
        write_text(run_dir / f"ipsec_status_{ns}.txt", out if out else f"<no output> (ok={ok})")

        ok_auto, out_auto = run_cmd_text(
            ["ip", "netns", "exec", ns, "ipsec", "auto", "--status"], timeout=8,
        )
        write_text(run_dir / f"ipsec_auto_status_{ns}.txt", out_auto if out_auto else f"<no output> (ok={ok_auto})")

        ok_auto_ns, out_auto_ns = run_cmd_text(
            [
                "ip", "netns", "exec", ns, "sh", "-lc",
                f"ctl='/run/pluto-{ns}/pluto.ctl'; "
                "if [ -S \"$ctl\" ]; then ipsec auto --ctlsocket \"$ctl\" --status; "
                "else echo '<missing namespace control socket>'; fi",
            ],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_auto_status_socket_{ns}.txt",
                   out_auto_ns if out_auto_ns else f"<no output> (ok={ok_auto_ns})")

        ok_log, out_log = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc",
             "test -f /var/log/pluto.log && tail -n 300 /var/log/pluto.log || true"],
            timeout=8,
        )
        write_text(run_dir / f"pluto_log_{ns}.txt", out_log if out_log else f"<no output> (ok={ok_log})")

        ok_pluto_out, out_pluto_out = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc",
             f"test -f /tmp/pluto_{ns}.out && tail -n 300 /tmp/pluto_{ns}.out || true"],
            timeout=8,
        )
        write_text(run_dir / f"pluto_out_{ns}.txt",
                   out_pluto_out if out_pluto_out else f"<no output> (ok={ok_pluto_out})")

        ok_up, out_up = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc",
             f"test -f /tmp/ipsec_up_{ns}.txt && cat /tmp/ipsec_up_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_up_{ns}.txt", out_up if out_up else f"<no output> (ok={ok_up})")

        ok_add, out_add = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc",
             f"test -f /tmp/ipsec_add_{ns}.txt && cat /tmp/ipsec_add_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_add_{ns}.txt", out_add if out_add else f"<no output> (ok={ok_add})")

        ok_add_first, out_add_first = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc",
             f"test -f /tmp/ipsec_add_first_{ns}.txt && cat /tmp/ipsec_add_first_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_add_first_{ns}.txt",
                   out_add_first if out_add_first else f"<no output> (ok={ok_add_first})")

        ok_whack, out_whack = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc",
             f"test -f /tmp/whack_status_{ns}.txt && cat /tmp/whack_status_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"whack_status_{ns}.txt", out_whack if out_whack else f"<no output> (ok={ok_whack})")

        ok_ns_conf, out_ns_conf = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc",
             f"test -f /tmp/ipsec_{ns}.conf && cat /tmp/ipsec_{ns}.conf || true"],
            timeout=8,
        )
        write_text(run_dir / f"ns_ipsec_conf_{ns}.txt",
                   out_ns_conf if out_ns_conf else f"<no output> (ok={ok_ns_conf})")

        ok_mode, out_mode = run_cmd_text(
            ["ip", "netns", "exec", ns, "sh", "-lc",
             f"test -f /tmp/ipsec_runtime_mode_{ns}.txt && cat /tmp/ipsec_runtime_mode_{ns}.txt || true"],
            timeout=8,
        )
        write_text(run_dir / f"ipsec_runtime_mode_{ns}.txt",
                   out_mode if out_mode else f"<no output> (ok={ok_mode})")

    # IKE ports capture from Eve perspective
    ok_tcp, out_tcp = run_cmd_text(
        [
            "ip", "netns", "exec", eve_ns, "timeout", "2", "tcpdump",
            "-n", "-vv", "-X", "-i", eve_if,
            "udp", "port", "500", "or", "udp", "port", "4500",
            "-c", "20",
        ],
        timeout=10,
    )
    write_text(run_dir / "ike_tcpdump_eve.txt", out_tcp if out_tcp else f"<no output> (ok={ok_tcp})")


def try_start_libreswan_namespaces(repo_root: Path, run_dir: Path) -> None:
    """Best-effort Libreswan bring-up in namespaces (no systemd)."""
    script = repo_root / "lab/scripts/07_start_libreswan_ns.sh"
    if not script.exists():
        write_text(run_dir / "libreswan_start.txt", "<script missing>")
        return
    ok, out = run_cmd_text(["bash", str(script)], timeout=120)
    write_text(run_dir / "libreswan_start.txt", out if out else f"<no output> (ok={ok})")


def detect_protocol_selection_from_evidence(run_dir: Path) -> tuple[str | None, str]:
    """Parse runtime evidence for observed protocol selection."""
    import re

    candidates = [
        run_dir / "ipsec_status_alice.txt",
        run_dir / "ipsec_status_bob.txt",
        run_dir / "ipsec_auto_status_alice.txt",
        run_dir / "ipsec_auto_status_bob.txt",
        run_dir / "whack_status_alice.txt",
        run_dir / "whack_status_bob.txt",
        run_dir / "pluto_log_alice.txt",
        run_dir / "pluto_log_bob.txt",
        run_dir / "pluto_out_alice.txt",
        run_dir / "pluto_out_bob.txt",
    ]

    # Preload file text in one pass to avoid repeated I/O
    file_texts = {}
    for path in candidates:
        if path.exists():
            file_texts[path.name] = path.read_text(encoding="utf-8", errors="ignore")

    # Parse explicit IKEv2 proposal lines first.
    for source_name, text in file_texts.items():
        match = re.search(r'"[^"]*"\s+IKEv2:\s*([A-Za-z0-9_+;-]+)', text)
        if match:
            return match.group(1), source_name

    # Parse free-form proposal mentions like:
    # "selected proposal aes_gcm-sha2;dh14"
    proposal_matchers = [
        re.compile(r"\bselected\s+proposal\s+([A-Za-z0-9_+;-]+)", re.IGNORECASE),
        re.compile(r"\bproposal\s+([A-Za-z0-9_+;-]+)", re.IGNORECASE),
        re.compile(r"\b(IKE_SA\s+[A-Za-z0-9_+;-]+)", re.IGNORECASE),
    ]
    for source_name, text in file_texts.items():
        for rx in proposal_matchers:
            m = rx.search(text)
            if not m:
                continue
            token = m.group(1).strip()
            if token.upper().startswith("IKE_SA "):
                token = token.split(None, 1)[1]
            if ";" in token:
                return token, source_name

    # Fallback to whack
    whack_text = file_texts.get("whack_status_alice.txt") or file_texts.get("whack_status_bob.txt") or ""
    cipher_kex_match = re.search(r"IKE_SA\s+([A-Za-z0-9_+;-]+)", whack_text)
    if cipher_kex_match:
        return cipher_kex_match.group(1), "whack_fallback"

    # Last fallback: infer kex token from negotiation logs like
    # "IKEv2: negotiated KE group dh2"
    for source_name, text in file_texts.items():
        kex = re.search(r"\b(dh\d+|mlkem\d+|kyber\d+)\b", text, re.IGNORECASE)
        if kex and re.search(r"\b(negotiat|selected|group|proposal|ikev2)\b", text, re.IGNORECASE):
            return f"aes_gcm-sha2;{kex.group(1).lower()}", source_name

    return None, "no_protocol_selection_found"


def parse_ike_line(ipsec_conf: Path) -> str:
    """Parse IKE line from ipsec.conf."""
    import re
    try:
        text = ipsec_conf.read_text(encoding="utf-8", errors="ignore")
        # Anchor to line start to avoid matching keys like "ikeport=5000"
        match = re.search(r'(?mi)^\s*ike\s*=\s*([^\n#]+)', text)
        if match:
            return match.group(1).strip()
    except Exception:
        pass
    return "aes_gcm-sha2;dh14"


def parse_runtime_ike_from_evidence(run_dir: Path) -> tuple[str | None, str]:
    """Parse Alice's runtime offered IKE list from evidence."""
    import re
    
    candidates = [
        (run_dir / "ipsec_add_alice.txt", "ipsec_add_alice"),
        (run_dir / "ipsec_add_first_alice.txt", "ipsec_add_first_alice"),
    ]

    for path, source_name in candidates:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        match = re.search(r'ike="?([A-Za-z0-9_+;,-]+)"?', text)
        if match:
            return match.group(1), source_name

    return None, "no_runtime_ike_found"


def parse_runtime_mode_from_evidence(run_dir: Path) -> tuple[str | None, str]:
    """Parse runtime fallback mode (e.g., 'classical-fallback')."""
    path = run_dir / "ipsec_runtime_mode_alice.txt"
    if path.exists():
        text = path.read_text(encoding="utf-8", errors="ignore").strip()
        if text and text != "<no output>":
            return text, "runtime_mode_file"
    return None, "no_runtime_mode"


def parse_ppk_usage_from_evidence(run_dir: Path) -> tuple[str | None, str]:
    """Parse PPK (Post-Quantum Preshared Key) usage evidence."""
    import re
    
    candidates = [
        (run_dir / "whack_status_alice.txt", "whack_alice"),
        (run_dir / "whack_status_bob.txt", "whack_bob"),
        (run_dir / "ipsec_auto_status_socket_alice.txt", "socket_alice"),
        (run_dir / "ipsec_auto_status_socket_bob.txt", "socket_bob"),
    ]

    for path, source_name in candidates:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        
        if "PSK" in text or "PPK" in text or "preshared" in text.lower():
            return "PSK_or_PPK_detected", source_name
        
        if "DH" in text and "PFS" in text:
            return "PFS_active", source_name

    return None, "no_ppk_evidence"
