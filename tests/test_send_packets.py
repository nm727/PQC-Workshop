from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path
import unittest


REPO = Path(__file__).resolve().parents[1]


class TestSendPackets(unittest.TestCase):
    def test_sender_emits_udp_packet(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(3)
        port = sock.getsockname()[1]

        script = REPO / "lab" / "scripts" / "05_send_packets.py"
        cmd = [sys.executable, str(script), "--dst", "127.0.0.1", "--port", str(port), "--count", "1", "--payload", "hello"]
        proc = subprocess.run(cmd, cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data, _addr = sock.recvfrom(4096)
        self.assertIn(b"hello|seq=0", data)
        sock.close()


if __name__ == "__main__":
    unittest.main()
