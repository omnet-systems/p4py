"""Use a synthetic mismatch to test failure retention without a target toolchain."""

import json
from unittest.mock import Mock, patch

from support import ProgramTest
from switch import Switch, check_pcap


class ReproducerTests(ProgramTest):
    def setUp(self):
        super().setUp()
        self.out.mkdir()
        (self.out / "program.json").write_text("pipeline")
        self.saved = self.root / "saved"

    def mktemp(self, **kwargs):
        self.saved.mkdir()
        return str(self.saved)

    def saved_trace(self, exc):
        self.assertIn(str(self.saved), " ".join(exc.__notes__))
        self.assertEqual((self.saved / "pipeline/program.json").read_text(), "pipeline")
        return json.loads((self.saved / "case.json").read_text())

    def test_packet_failure_retains_inputs_and_control_history(self):
        switch = Switch(self.out)
        with patch("switch.subprocess.run") as invoke:
            invoke.return_value.stdout = "Done"
            switch.command("table_add t a 1 => 2")
        with (
            patch.object(switch, "_expect", side_effect=AssertionError("wrong bytes")),
            patch("switch.tempfile.mkdtemp", self.mktemp),
            self.assertRaises(AssertionError) as exc,
        ):
            switch.expect(b"in", 1, b"out", ingress=2)
        events = self.saved_trace(exc.exception)["events"]
        self.assertEqual(events[0], {"command": "table_add t a 1 => 2"})
        self.assertEqual(events[1], {"input": "696e", "ingress": 2, "port": 1, "output": "6f7574"})

    def test_file_input_retains_malformed_frame_and_drop_positions(self):
        with (
            patch("switch._check_pcap", side_effect=AssertionError("unexpected send")),
            patch("switch.tempfile.mkdtemp", self.mktemp),
            self.assertRaises(AssertionError) as exc,
        ):
            check_pcap(self.out, [bytes(13)], {0: [], 1: [], 2: []}, drops=[0])
        trace = self.saved_trace(exc.exception)
        self.assertEqual(trace["inputs"], ["00" * 13])
        self.assertEqual(trace["drops"], [0])

    def test_wrong_switch_decision_advances_the_frame_for_the_next_case(self):
        switch = Switch(self.out)
        switch.ports = [Mock()]
        switch.ports[0].send.return_value = 2
        switch.proc = Mock()
        switch.proc.poll.return_value = None
        switch.log = self.root / "switch.log"
        switch.log.write_text("[0.0] [cxt 0] Dropping packet at the end of ingress\n")
        with (
            patch("switch.select.select", return_value=([], [], [])),
            patch("switch.tempfile.mkdtemp", self.mktemp),
            self.assertRaisesRegex(AssertionError, "Dropping packet") as exc,
        ):
            switch.expect(b"in", 1, b"out")
        self.assertEqual(switch.frames, 1)
        self.assertIn("Transmitting packet", str(exc.exception))
        self.assertEqual(self.saved_trace(exc.exception)["events"][0]["port"], 1)
