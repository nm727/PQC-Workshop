from __future__ import annotations

from pathlib import Path
import unittest


REPO = Path(__file__).resolve().parents[1]


class TestMinimalStructure(unittest.TestCase):
    def test_required_files_exist(self) -> None:
        required = [
            "docker/Dockerfile",
            "lab/configs/ipsec.conf",
            "lab/data/events.log",
            "lab/scripts/start_topology.sh",
            "lab/scripts/05_send_packets.py",
            "lab/scripts/06_mitm_demo.sh",
            "lab/scripts/09_quantum_mitm_flow.py",
            "README.md",
        ]
        missing = [p for p in required if not (REPO / p).exists()]
        self.assertEqual(missing, [], f"Missing required files: {missing}")


if __name__ == "__main__":
    unittest.main()
