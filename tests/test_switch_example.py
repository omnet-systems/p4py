"""Python API and CLI coverage for examples/ethernet_switch.py."""
import importlib.util
import json
import unittest

from support import EXAMPLES, ProgramTest, ROOT, cli

SWITCH_SOURCE = EXAMPLES / "ethernet_switch.py"
SWITCH_VECTORS = json.loads((ROOT / "tests/vectors.json").read_text(encoding="utf-8"))[2:4]
FRAME_HEX = SWITCH_VECTORS[0]["frame_hex"]
FRAME = bytes.fromhex(FRAME_HEX)
DST_MAC = "02:00:00:00:00:01"
BAD_ENTRIES = [
    ("unknown_resource", {"unknown": {DST_MAC: 2}}),
    ("invalid_mac", {"ports": {"not-a-mac": 2}}),
    ("invalid_port", {"ports": {DST_MAC: 511}}),
    ("wrong_shape", {"ports": []}),
]


def load_switch_example():
    try:
        from examples import ethernet_switch
        return ethernet_switch
    except ModuleNotFoundError as exc:
        if exc.name not in ("examples", "examples.ethernet_switch"):
            raise
        spec = importlib.util.spec_from_file_location("ethernet_switch", SWITCH_SOURCE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


class SwitchExampleTests(ProgramTest):
    def write_entries(self, name, payload):
        path = self.root / name
        text = payload if isinstance(payload, str) else json.dumps(payload)
        path.write_text(text, encoding="utf-8")
        return path

    def test_vectors_fresh_sessions(self):
        from p4py import Session

        example = load_switch_example()
        for index, row in enumerate(SWITCH_VECTORS, start=2):
            with self.subTest(vector=index):
                self.assertEqual(row["program"], "ethernet_switch")
                session = Session(example.receive)
                session.install(row["entries"])
                result = session.process(bytes.fromhex(row["frame_hex"]), ingress=row["ingress"])
                self.assertEqual(result.to_dict(), row["expected"])

    def test_miss_hit_and_replace_with_port_zero(self):
        from p4py import MAC, Session

        example = load_switch_example()
        session = Session(example.receive)
        self.assertEqual(session.process(FRAME, ingress=0).to_dict(), SWITCH_VECTORS[0]["expected"])
        session.resources["ports"][MAC(DST_MAC)] = 2
        self.assertEqual(session.process(FRAME, ingress=0).to_dict(), SWITCH_VECTORS[1]["expected"])
        session.install({"ports": {DST_MAC: 0}})
        self.assertEqual(
            session.process(FRAME, ingress=0).to_dict(),
            {"decision": "send", "port": 0, "frame_hex": FRAME_HEX},
        )

    def test_separate_session_state(self):
        from p4py import MAC, Session

        example = load_switch_example()
        first, second = Session(example.receive), Session(example.receive)
        first.resources["ports"][MAC(DST_MAC)] = 2
        self.assertEqual(first.process(FRAME, ingress=0).to_dict(), SWITCH_VECTORS[1]["expected"])
        self.assertEqual(second.process(FRAME, ingress=0).to_dict(), SWITCH_VECTORS[0]["expected"])

    def test_invalid_or_unknown_entries_rejected(self):
        from p4py import Error, Session
        example = load_switch_example()
        for label, entries in BAD_ENTRIES:
            with self.subTest(case=label):
                session = Session(example.receive)
                with self.assertRaises((Error, KeyError, TypeError, ValueError)):
                    session.install(entries)

    def test_cli_simulate_vectors(self):
        for index, row in enumerate(SWITCH_VECTORS, start=2):
            with self.subTest(vector=index):
                entries = self.write_entries(f"entries-{index}.json", row["entries"])
                proc = cli("simulate", str(SWITCH_SOURCE), "--entries", str(entries),
                           "--ingress", str(row["ingress"]), stdin=row["frame_hex"] + "\n")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stderr, "")
                lines = proc.stdout.splitlines()
                self.assertEqual(len(lines), 1)
                self.assertEqual(json.loads(lines[0]), row["expected"])

    def test_cli_invalid_inputs_do_not_drop(self):
        frame_in = FRAME_HEX + "\n"
        cases = [
            *((label, self.write_entries(f"{label}.json", payload), frame_in) for label, payload in BAD_ENTRIES),
            ("invalid_json", self.write_entries("bad.json", "{bad"), frame_in),
            ("missing_entries", self.root / "missing.json", frame_in),
            ("invalid_hex", self.write_entries("empty.json", {}), "not-hex\n"),
        ]
        for label, entries, stdin in cases:
            with self.subTest(case=label):
                proc = cli("simulate", str(SWITCH_SOURCE), "--entries", str(entries), "--ingress", "0", stdin=stdin)
                self.assertIn(proc.returncode, (1, 2), proc.stderr)
                self.assertEqual(proc.stdout, "")
                self.assertEqual(json.loads(proc.stderr)["severity"], "error")


if __name__ == "__main__":
    unittest.main()
