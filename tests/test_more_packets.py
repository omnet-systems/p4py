"""M4 independent differential cases. The same bytes run on simple_switch."""

import json

from differential import nat_cases
from protocol_vectors import ENTRIES, arp_frame
from router_vectors import ipv4_frame
from support import EXAMPLES, ProgramTest, cli


class TraceTests(ProgramTest):
    def test_nat_full_checksum_including_nonzero_padding(self):
        cases = list(nat_cases())
        path = self.root / "entries.json"
        path.write_text(json.dumps(ENTRIES["nat"]))
        result = cli(
            "simulate",
            EXAMPLES / "nat.py",
            "--entries",
            path,
            stdin="".join(frame.hex() + "\n" for _, frame, _ in cases),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any(out[50:52] == b"\x00\x00" for _, _, out in cases))
        for (label, data, expected), line in zip(cases, result.stdout.splitlines(), strict=True):
            with self.subTest(case=label, frame=data.hex()):
                self.assertEqual(
                    json.loads(line), {"decision": "send", "port": 1, "frame_hex": expected.hex()}
                )

    def test_parser_errors_skip_counters(self):
        from support import example

        from p4py import Session

        telemetry = Session(example("telemetry").receive)
        for frame in (bytes(13), ipv4_frame()[:20], ipv4_frame()[:33]):
            self.assertIsNone(telemetry.process(frame).port)
        self.assertEqual(telemetry.resources["traffic"].values(), (0, 0))
        self.assertIsNone(telemetry.process(arp_frame()).port)
        self.assertEqual(telemetry.resources["traffic"].values(), (1, 0))

    def test_invalid_arp_shape_and_truncated_tag(self):
        arp = arp_frame()
        frames = [arp[:14] + b"\x00\x02" + arp[16:], arp[:18] + b"\x08" + arp[19:]]
        result = cli("simulate", EXAMPLES / "arp.py", stdin="".join(f.hex() + "\n" for f in frames))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            [json.loads(line)["decision"] for line in result.stdout.splitlines()], ["drop", "drop"]
        )
        result = cli("simulate", EXAMPLES / "vlan.py", stdin="00" * 12 + "81000001\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["decision"], "drop")
