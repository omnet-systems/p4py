"""Contract and fixture tests for the seven M4 example programs."""

from __future__ import annotations

import struct
import unittest
from ipaddress import IPv4Address

from protocol_vectors import ENTRIES, arp_frame, protocol_cases, tcp_frame
from router_vectors import checksum
from support import example

REMAINING_EXAMPLES = (
    "vlan",
    "firewall",
    "ecmp",
    "nat",
    "telemetry",
    "arp",
    "protocol_dispatch",
)


def _expected_dict(port: int | None, frame: bytes | None) -> dict:
    if port is None:
        return {"decision": "drop", "port": None, "frame_hex": None}
    assert frame is not None
    return {"decision": "send", "port": port, "frame_hex": frame.hex()}


def _tcp_pseudo_and_segment(frame: bytes) -> tuple[bytes, bytes, bytes]:
    total_length = int.from_bytes(frame[16:18], "big")
    proto = frame[23]
    tcp_length = total_length - 20
    pseudo = struct.pack("!4s4sBBH", frame[26:30], frame[30:34], 0, proto, tcp_length)
    segment = frame[34 : 34 + tcp_length]
    padding = frame[34 + tcp_length :]
    return pseudo, segment, padding


class ProtocolFixtureTests(unittest.TestCase):
    def test_remaining_seven_example_keys_and_frame_lengths(self):
        cases = protocol_cases()
        self.assertEqual(set(cases), set(REMAINING_EXAMPLES))
        for name, rows in cases.items():
            self.assertTrue(rows, name)
            for label, frame, port, out in rows:
                with self.subTest(example=name, case=label):
                    self.assertGreaterEqual(len(frame), 14)
                    if port is None:
                        self.assertIsNone(out)
                    else:
                        self.assertIsNotNone(out)
                        self.assertGreaterEqual(len(out), 14)

    def test_tcp_and_nat_checksums_exclude_ethernet_padding(self):
        padded_checked = 0
        for label, frame, port, out in protocol_cases()["nat"]:
            if port is None:
                continue
            with self.subTest(case=label):
                self.assertEqual(port, 1)
                self.assertIsNotNone(out)
                self.assertEqual(len(out), len(frame))
                self.assertEqual(checksum(frame[14:34]), 0)
                self.assertEqual(checksum(out[14:34]), 0)
                self.assertEqual(IPv4Address(frame[26:30]), IPv4Address("192.0.2.4"))
                self.assertEqual(IPv4Address(out[26:30]), IPv4Address("198.51.100.4"))
                self.assertEqual(out[:14], frame[:14])
                self.assertEqual(out[30:34], frame[30:34])
                self.assertNotEqual(out[24:26], frame[24:26])
                self.assertNotEqual(out[50:52], frame[50:52])

                in_pseudo, in_seg, in_pad = _tcp_pseudo_and_segment(frame)
                out_pseudo, out_seg, out_pad = _tcp_pseudo_and_segment(out)
                self.assertEqual(checksum(in_pseudo + in_seg), 0)
                self.assertEqual(checksum(out_pseudo + out_seg), 0)
                self.assertEqual(out_seg[:16], in_seg[:16])
                self.assertEqual(out_seg[18:], in_seg[18:])
                self.assertEqual(out_pad, in_pad)
                if in_pad:
                    padded_checked += 1
                    self.assertTrue(all(b != 0 for b in in_pad))
                    self.assertNotEqual(checksum(in_pseudo + in_seg + in_pad), 0)
                    self.assertNotEqual(checksum(out_pseudo + out_seg + out_pad), 0)
        self.assertGreaterEqual(padded_checked, 3)

    def test_telemetry_sequence_contract(self):
        rows = protocol_cases()["telemetry"]
        self.assertEqual(len(rows), 3)
        (
            (_, arp_in, arp_port, arp_out),
            (_, ip1_in, ip1_port, ip1_out),
            (_, ip2_in, ip2_port, ip2_out),
        ) = rows
        self.assertEqual(int.from_bytes(arp_in[12:14], "big"), 0x0806)
        self.assertIsNone(arp_port)
        self.assertIsNone(arp_out)
        for ip_in, ip_port, ip_out in ((ip1_in, ip1_port, ip1_out), (ip2_in, ip2_port, ip2_out)):
            self.assertEqual(int.from_bytes(ip_in[12:14], "big"), 0x0800)
            self.assertEqual(checksum(ip_in[14:34]), 0)
            self.assertEqual(ip_port, 1)
            self.assertEqual(ip_out, ip_in)

    def test_vlan_and_arp_wire_layout(self):
        arp = arp_frame()
        self.assertEqual(len(arp), 60)
        self.assertEqual(int.from_bytes(arp[12:14], "big"), 0x0806)
        self.assertEqual(struct.unpack("!HHBBH", arp[14:22]), (1, 0x0800, 6, 4, 1))

        for label, frame, port, out in protocol_cases()["vlan"]:
            with self.subTest(case=label):
                if port is not None:
                    self.assertEqual(port, 2)
                    self.assertIsNotNone(out)
                    self.assertEqual(len(out), len(frame) + 4)
                    self.assertEqual(out[:12], frame[:12])
                    self.assertEqual(int.from_bytes(out[12:14], "big"), 0x8100)
                    self.assertEqual(int.from_bytes(out[14:16], "big"), 100)
                    self.assertEqual(out[16:], frame[12:])


class ProtocolExampleTests(unittest.TestCase):
    def test_all_seven_example_sessions(self):
        from p4py import Session

        for name, rows in protocol_cases().items():
            with self.subTest(example=name):
                module = example(name)
                session = Session(module.receive)
                session.install(ENTRIES.get(name, {}))
                for label, frame, port, expected in rows:
                    with self.subTest(case=label):
                        self.assertEqual(
                            session.process(frame).to_dict(),
                            _expected_dict(port, expected),
                        )

    def test_nat_miss_without_entries(self):
        from p4py import Session

        module = example("nat")
        session = Session(module.receive)
        self.assertEqual(
            session.process(tcp_frame(src="192.0.2.4", payload=b"abc")).to_dict(),
            _expected_dict(None, None),
        )

    def test_telemetry_counters_and_fresh_session(self):
        from p4py import Session

        module = example("telemetry")
        session = Session(module.receive)
        self.assertEqual(session.resources["traffic"].values(), (0, 0))
        for label, frame, port, expected in protocol_cases()["telemetry"]:
            with self.subTest(case=label):
                self.assertEqual(
                    session.process(frame).to_dict(),
                    _expected_dict(port, expected),
                )
        self.assertEqual(session.resources["traffic"].values(), (1, 2))

        fresh = Session(module.receive)
        self.assertEqual(fresh.resources["traffic"].values(), (0, 0))


if __name__ == "__main__":
    unittest.main()
