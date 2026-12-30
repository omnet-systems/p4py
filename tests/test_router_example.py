"""Contract and fixture tests for examples/ipv4_router.py."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

from router_vectors import ROUTES, checksum, ipv4_frame, router_cases
from support import EXAMPLES, cli


def _expected_dict(port: int | None, frame: bytes | None) -> dict:
    if port is None:
        return {"decision": "drop", "port": None, "frame_hex": None}
    assert frame is not None
    return {"decision": "send", "port": port, "frame_hex": frame.hex()}


class RouterFixtureTests(unittest.TestCase):
    def test_checksum_known_vectors(self):
        self.assertEqual(checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220D)
        self.assertEqual(checksum(b"\x01\x02\x03"), 0xFBFD)

    def test_derived_checksums_and_padding(self):
        by_name = {name: (frame, port, out) for name, frame, port, out in router_cases()}

        frame2, port2, out2 = by_name["lpm_24_ttl2"]
        self.assertEqual(port2, 2)
        self.assertEqual(len(frame2), 60)
        self.assertEqual(int.from_bytes(frame2[24:26], "big"), 0xB97C)
        self.assertEqual(int.from_bytes(out2[24:26], "big"), 0xBA7C)
        self.assertTrue(all(b != 0 for b in frame2[34:]))
        self.assertEqual(out2[34:], frame2[34:])

        frame255, port255, out255 = by_name["ttl_255_forward"]
        self.assertEqual(port255, 2)
        self.assertEqual(int.from_bytes(frame255[24:26], "big"), 0xBC7B)
        self.assertEqual(int.from_bytes(out255[24:26], "big"), 0xBD7B)

        for name, frame, port, out in router_cases():
            if port is not None:
                with self.subTest(case=name):
                    self.assertEqual(len(out), len(frame))
                    self.assertEqual(checksum(out[14:34]), 0)
                    self.assertEqual(out[34:], frame[34:])


class RouterExampleTests(unittest.TestCase):
    def _load_router(self):
        path = EXAMPLES / "ipv4_router.py"
        name = f"_p4py_router_example_{id(self)}"
        spec = importlib.util.spec_from_file_location(name, path)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        self.addCleanup(sys.modules.pop, name, None)
        spec.loader.exec_module(module)
        return module

    def test_session_fixtures(self):
        from p4py import Session

        router = self._load_router()
        session = Session(router.receive)
        session.install(ROUTES)
        for name, frame, port, expected in router_cases():
            with self.subTest(case=name):
                self.assertEqual(session.process(frame).to_dict(), _expected_dict(port, expected))

    def test_session_miss_without_entries(self):
        from p4py import Session

        router = self._load_router()
        session = Session(router.receive)
        drop_result = {"decision": "drop", "port": None, "frame_hex": None}
        for dst in ("192.0.2.8", "192.0.3.8"):
            with self.subTest(dst=dst):
                self.assertEqual(session.process(ipv4_frame(dst=dst, ttl=2)).to_dict(), drop_result)

    def test_cli_simulate_with_entries(self):
        cases = router_cases()
        with tempfile.TemporaryDirectory() as tmp:
            entries_path = Path(tmp) / "entries.json"
            entries_path.write_text(json.dumps(ROUTES), encoding="utf-8")
            stdin = "\n".join(frame.hex() for _, frame, _, _ in cases) + "\n"
            proc = cli("simulate", "--entries", str(entries_path), str(EXAMPLES / "ipv4_router.py"), stdin=stdin)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        actual = [json.loads(line) for line in proc.stdout.splitlines()]
        expected = [_expected_dict(port, out) for _, _, port, out in cases]
        self.assertEqual(actual, expected)

    def test_cli_simulate_without_entries_misses(self):
        frame = ipv4_frame(dst="192.0.2.8", ttl=2)
        proc = cli("simulate", str(EXAMPLES / "ipv4_router.py"), stdin=frame.hex() + "\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), {"decision": "drop", "port": None, "frame_hex": None})


if __name__ == "__main__":
    unittest.main()
