from __future__ import annotations

import argparse
import socket
import time
from datetime import datetime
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


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Send custom UDP packets for lab testing")
    parser.add_argument("--dst", default="127.0.0.1", help="Destination IP")
    parser.add_argument("--port", type=int, default=500, help="Destination UDP port")
    parser.add_argument("--count", type=int, default=3, help="Packet count")
    parser.add_argument("--interval", type=float, default=0.5, help="Delay between packets (seconds)")
    parser.add_argument("--payload", default="IKE-DEMO-PAYLOAD-0123456789", help="Packet payload text")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    target = (args.dst, args.port)

    log("PACKET", f"Sending {args.count} UDP packet(s) to {args.dst}:{args.port}")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for i in range(args.count):
            body = f"{args.payload}|seq={i}".encode("utf-8")
            sock.sendto(body, target)
            log("PACKET", f"sent #{i} bytes={len(body)}")
            if i < args.count - 1:
                time.sleep(args.interval)

    log("PACKET", "Done")


if __name__ == "__main__":
    main()
