from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]


def load_module():
    p = REPO / "lab" / "scripts" / "09_quantum_mitm_flow.py"
    spec = importlib.util.spec_from_file_location("quantum_mitm_flow", p)
    if spec is None or spec.loader is None:
        raise RuntimeError("Cannot load module")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class TestQuantumMitmFlow(unittest.TestCase):
    def test_strip_pqc_changes_list(self) -> None:
        m = load_module()
        out, _desc = m.apply_mitm_strategy("aes_gcm-sha2;dh14+mlkem768", "strip-pqc")
        self.assertEqual(out, "aes_gcm-sha2;dh14")

    def test_weak_algorithms_decrypt_hello(self) -> None:
        if importlib.util.find_spec("qiskit") is None or importlib.util.find_spec("qiskit_aer") is None:
            self.skipTest("Qiskit runtime not installed in this environment")
        m = load_module()
        c1, _d1, _counts1, _n1, phi1 = m.demo_quantum_break("hello", "xor-phi15")
        c2, _d2, _counts2, _n2, phi2 = m.demo_quantum_break("hello", "shift-phi15")
        p1 = m.WEAK_ALGORITHMS["xor-phi15"].decrypt_fn(c1, phi1)
        p2 = m.WEAK_ALGORITHMS["shift-phi15"].decrypt_fn(c2, phi2)
        self.assertNotEqual(c1, [])
        self.assertNotEqual(c2, [])
        self.assertEqual(p1, "hello")
        self.assertEqual(p2, "hello")

    def test_negotiation_to_weak_mapping(self) -> None:
        m = load_module()
        self.assertEqual(m.select_weak_algo("aes_gcm-sha2;dh14", "auto"), "xor-phi15")
        self.assertEqual(m.select_weak_algo("aes128-sha1;dh2", "auto"), "shift-phi15")

    def test_parse_tcpdump_extracts_ciphertext(self) -> None:
        m = load_module()
        sample = (
            "12:34:56.123456 IP 10.0.1.1.12345 > 10.0.2.2.500: UDP, length 21\n"
            "\t0x0000:  4500 0031 0000 4000 4011 0000 0a00 0101\n"
            "\t0x0010:  0a00 0202 3039 01f4 001d 0000 4354 3a31\n"
            "\t0x0020:  2c32 2c33 2c34 2c35\n"
        )
        parsed = m.parse_tcpdump_detailed(sample)
        self.assertEqual(parsed["packet_size"], 21)
        self.assertEqual(parsed["ciphertext"], [1, 2, 3, 4, 5])
        self.assertIn("CT:1,2,3,4,5", parsed.get("payload_ascii", ""))

    def test_parse_tcpdump_handles_grouped_hex_format(self) -> None:
        m = load_module()
        sample = (
            "12:00:00.000001 IP 10.0.1.1.1111 > 10.0.2.2.500: UDP, length 24\n"
            "\t0x0000:  4500 0034 1234 0000 4011 aaaa 0a00 0101\n"
            "\t0x0010:  0a00 0202 0457 01f4 0020 bbbb 4354 3a31\n"
            "\t0x0020:  3030 2c31 3039 2c31 3030 2c31 3030 2c31\n"
            "\t0x0030:  3033\n"
        )
        parsed = m.parse_tcpdump_detailed(sample)
        self.assertEqual(parsed["ciphertext"], [100, 109, 100, 100, 103])

    def test_runtime_evidence_selection_parsing(self) -> None:
        m = load_module()
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            (run_dir / "ipsec_status_alice.txt").write_text(
                "Connection state: selected proposal aes_gcm-sha2;dh14\n",
                encoding="utf-8",
            )
            sel, src = m.detect_protocol_selection_from_evidence(run_dir)
            self.assertEqual(sel, "aes_gcm-sha2;dh14")
            self.assertEqual(src, "ipsec_status_alice.txt")

    def test_runtime_evidence_kex_token_fallback(self) -> None:
        m = load_module()
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            (run_dir / "pluto_log_bob.txt").write_text(
                "IKEv2: negotiated KE group dh2\n",
                encoding="utf-8",
            )
            sel, src = m.detect_protocol_selection_from_evidence(run_dir)
            self.assertEqual(sel, "aes_gcm-sha2;dh2")
            self.assertEqual(src, "pluto_log_bob.txt")


if __name__ == "__main__":
    unittest.main()
