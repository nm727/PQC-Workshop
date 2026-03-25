"""Network utilities: namespaces, iptables, tcpdump."""

from __future__ import annotations

import os
import subprocess
import time
import re
from pathlib import Path
from typing import Callable


def ns_exists(name: str) -> bool:
    """Check if a network namespace exists."""
    try:
        out = subprocess.run(["ip", "netns", "list"], check=True, capture_output=True, text=True)
        return any(line.split()[0] == name for line in out.stdout.splitlines() if line.strip())
    except Exception:
        return False


def run_cmd_text(cmd: list[str], timeout: int = 5) -> tuple[bool, str]:
    """Run a command and return (success, output_text)."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        output = (result.stdout or result.stderr or "").strip()
        return result.returncode == 0, output
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def apply_iptables_packet_drop(namespace: str, length_min: int = 200, ike_port: int = 500) -> tuple[bool, str]:
    """Deploy iptables rules in namespace to drop large packets on IKE port."""
    rules = [
        # Drop outbound IKE packets > length_min (likely contains PQC KEX tokens)
        [
            "ip", "netns", "exec", namespace, "iptables",
            "-I", "OUTPUT", "1",
            "-p", "udp", "--dport", str(ike_port),
            "-m", "length", f"--length", f"{length_min}:",
            "-j", "DROP",
        ],
        # Drop inbound replies > length_min (policy enforcement)
        [
            "ip", "netns", "exec", namespace, "iptables",
            "-I", "INPUT", "1",
            "-p", "udp", "--sport", str(ike_port),
            "-m", "length", "--length", f"{length_min}:",
            "-j", "DROP",
        ],
    ]

    results = []
    for rule in rules:
        ok, out = run_cmd_text(rule, timeout=5)
        results.append((ok, out))

    success = all(ok for ok, _ in results)
    combined_out = "\n".join(out for _, out in results)
    status_msg = f"Deployed iptables rules in {namespace}: {combined_out}"
    return success, status_msg


def log_eve_network_state(eve_ns: str, event_file: Path | None = None) -> None:
    """Log Eve's network configuration for debugging."""
    from .logging import log
    
    log("EVE-NET", "Eve network state snapshot", event_file)

    checks = [
        ("ip_forward", ["ip", "netns", "exec", eve_ns, "sysctl", "net.ipv4.ip_forward"]),
        ("forward_rules", ["ip", "netns", "exec", eve_ns, "iptables", "-S", "FORWARD"]),
        ("interfaces", ["ip", "netns", "exec", eve_ns, "ip", "-br", "addr"]),
        ("routes", ["ip", "netns", "exec", eve_ns, "ip", "route"]),
    ]

    for label, cmd in checks:
        ok, out = run_cmd_text(cmd)
        status = "ok" if ok else "error"
        log("EVE-NET", f"{label} ({status}):", event_file)
        if out:
            for line in out.splitlines()[:20]:
                log("EVE-NET", f"  {line}", event_file)
        else:
            log("EVE-NET", "  <no output>", event_file)


def send_ciphertext_from_alice(
    alice_ns: str,
    bob_ip: str,
    port: int,
    ciphertext: list[int],
    packet_count: int = 1,
    packet_interval: float = 0.2,
    payload_override: str | None = None,
) -> None:
    """Send UDP packets with ciphertext payload from Alice namespace."""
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
    """Parse tcpdump -X output to extract packet and ciphertext details."""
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

    # Extract packet size from timestamped headers (avoid snapshot line)
    header_lengths = re.findall(
        r"(?m)^\d{2}:\d{2}:\d{2}\.\d+\s+IP\s+.*?\blength\s+(\d+)\b",
        tcpdump_output,
    )
    if header_lengths:
        packet_info["packet_size"] = int(header_lengths[-1])

    # Parse hex dump lines robustly
    full_bytes = bytearray()
    for raw_line in tcpdump_output.splitlines():
        m = re.match(r"^\s*0x([0-9a-fA-F]+):\s*(.*)$", raw_line)
        if not m:
            continue

        rest = m.group(2)
        hex_section = re.split(r"\s{2,}", rest, maxsplit=1)[0]
        hex_only = re.sub(r"[^0-9a-fA-F]", "", hex_section)
        if not hex_only:
            continue

        if len(hex_only) % 2 == 1:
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

                # Extract ciphertext from "CT:num,num,num" format
                ct_match = re.search(r"CT:(\d+(?:,\d+)*)", payload_ascii)
                if ct_match:
                    ct_string = ct_match.group(1)
                    packet_info["ciphertext"] = [int(x) for x in ct_string.split(",")]
                    packet_info["debug"]["matched_ct_string"] = ct_string

            except (ValueError, UnicodeDecodeError) as exc:
                packet_info["debug"]["decode_error"] = str(exc)

    return packet_info


def capture_ciphertext_from_eve(
    eve_ns: str, eve_if: str, port: int, timeout_sec: int, trigger_send: Callable | None = None
) -> tuple[list[int] | None, dict]:
    """
    Capture UDP packets via tcpdump in Eve's namespace.
    Returns (extracted_ciphertext, packet_analysis_dict).
    """
    cmd = [
        "ip", "netns", "exec", eve_ns, "timeout", str(timeout_sec), "tcpdump",
        "-X", "-n", "-v", "-i", eve_if,
        "udp", "port", str(port), "-l",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(0.5)
    if trigger_send is not None:
        trigger_send()
    output, _ = proc.communicate()

    packet_analysis = parse_tcpdump_detailed(output)
    ciphertext = packet_analysis.get("ciphertext")

    return ciphertext, packet_analysis
