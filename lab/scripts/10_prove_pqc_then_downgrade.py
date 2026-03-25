from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
FLOW = REPO_ROOT / "lab/scripts/09_quantum_mitm_flow.py"
TOPO = REPO_ROOT / "lab/scripts/start_topology.sh"


def run(cmd: list[str], env: dict[str, str] | None = None) -> tuple[int, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out


def newest_run(dir_path: Path) -> Path | None:
    if not dir_path.exists():
        return None
    runs = [p for p in dir_path.iterdir() if p.is_dir()]
    if not runs:
        return None
    return max(runs, key=lambda p: p.stat().st_mtime)


def read_text(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def has_pq_tokens(text: str) -> bool:
    return bool(re.search(r"\b(mlkem\d+|kyber\d+|ppk|pqc)\b", text, flags=re.IGNORECASE))


def extract_selection(run_dir: Path) -> str:
    return read_text(run_dir / "protocol_selection.txt").strip()


def extract_kex(run_dir: Path) -> str:
    return read_text(run_dir / "kex_tokens.txt").strip()


def baseline_has_real_pq(run_dir: Path) -> bool:
    selection = extract_selection(run_dir)
    kex = extract_kex(run_dir)
    up_a = read_text(run_dir / "ipsec_up_alice.txt")
    up_b = read_text(run_dir / "ipsec_up_bob.txt")
    mode_a = read_text(run_dir / "ipsec_runtime_mode_alice.txt")
    mode_b = read_text(run_dir / "ipsec_runtime_mode_bob.txt")
    ppk_evidence = read_text(run_dir / "ppk_evidence.txt").strip().lower()

    if "classical-fallback" in (mode_a + mode_b).lower():
        return False

    if ppk_evidence == "ppk-auth-used":
        return True

    combined = "\n".join([selection, kex, up_a, up_b])
    return has_pq_tokens(combined)


def main() -> int:
    parser = argparse.ArgumentParser(description="Prove PQ-negotiated baseline then downgraded outcome.")
    parser.add_argument("--base-dir", default=str(REPO_ROOT / "lab/data/proof-runs"))
    parser.add_argument("--message", default="proof")
    args = parser.parse_args()

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    root = Path(args.base_dir) / stamp
    baseline_dir = root / "baseline"
    downgrade_dir = root / "downgrade"
    baseline_dir.mkdir(parents=True, exist_ok=True)
    downgrade_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["TOPOLOGY_MODE"] = "mitm"

    code, out = run(["bash", str(TOPO)], env=env)
    print(out, end="")
    if code != 0:
        print("[PROOF] FAIL: topology setup failed")
        return 10

    base_cmd = [
        "python3", str(FLOW),
        "--mode", "mitm",
        "--strategy", "none",
        "--collect-evidence",
        "--start-libreswan",
        "--no-live-capture",
        "--message", args.message,
        "--evidence-dir", str(baseline_dir),
    ]
    code, out = run(base_cmd, env=env)
    print(out, end="")
    if code != 0:
        print("[PROOF] FAIL: baseline run failed")
        return 11

    b_run = newest_run(baseline_dir)
    if b_run is None:
        print("[PROOF] FAIL: baseline artifacts missing")
        return 12

    b_sel = extract_selection(b_run)
    print(f"[PROOF] Baseline selection: {b_sel}")

    if not baseline_has_real_pq(b_run):
        print("[PROOF] UNPROVEN: no runtime PQ negotiation evidence in baseline")
        print(f"[PROOF] Baseline artifacts: {b_run}")
        return 2

    down_cmd = [
        "python3", str(FLOW),
        "--mode", "mitm",
        "--strategy", "strip-pqc",
        "--collect-evidence",
        "--start-libreswan",
        "--no-live-capture",
        "--message", args.message,
        "--evidence-dir", str(downgrade_dir),
    ]
    code, out = run(down_cmd, env=env)
    print(out, end="")
    if code != 0:
        print("[PROOF] FAIL: downgrade run failed")
        return 13

    d_run = newest_run(downgrade_dir)
    if d_run is None:
        print("[PROOF] FAIL: downgrade artifacts missing")
        return 14

    d_sel = extract_selection(d_run)
    print(f"[PROOF] Downgrade selection: {d_sel}")

    if has_pq_tokens(d_sel):
        print("[PROOF] FAIL: downgrade selection still contains PQ token")
        return 3

    if b_sel == d_sel:
        print("[PROOF] FAIL: downgrade did not change negotiated outcome")
        return 4

    print("[PROOF] PASS: runtime baseline negotiated PQ; downgrade changed outcome to non-PQ")
    print(f"[PROOF] Baseline artifacts: {b_run}")
    print(f"[PROOF] Downgrade artifacts: {d_run}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
