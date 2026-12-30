"""Independent regression tests for IPv6 hop_limit and TCP port edits."""

from __future__ import annotations

import json
import struct
import unittest
from ipaddress import IPv6Address

from router_vectors import checksum
from support import ProgramTest, cli

from p4py import build, check

_INPUT_DST = bytes.fromhex("020000000001")
_INPUT_SRC = bytes.fromhex("020000000002")
_ETH_IPV6 = 0x86DD
_TCP_PROTO = 6
_UDP_PROTO = 17
_FRAG_EXT = 44
_NEW_DST_PORT = 8443

SOURCE = """from p4py import drop, run, send


def receive(packet):
    ip = packet.ipv6
    if ip is None:
        return drop()
    tcp = packet.tcp
    if tcp is None:
        return drop()
    if ip.hop_limit >= 2:
        ip.hop_limit -= 1
        tcp.dst_port = 8443
        return send(2)
    return drop()


if __name__ == "__main__":
    run(receive)
"""


def _tcp_checksum_v6(src: bytes, dst: bytes, segment_zero: bytes) -> int:
    pseudo = struct.pack("!16s16sI3xB", src, dst, len(segment_zero), _TCP_PROTO)
    return checksum(pseudo + segment_zero)


def _ipv6_tcp_frame(
    *,
    src: str = "2001:db8::1",
    dst: str = "2001:db8::2",
    hop_limit: int = 64,
    src_port: int = 44321,
    dst_port: int = 443,
    payload: bytes = b"",
    padding: bytes = b"",
    corrupt_checksum: int = 0,
    version: int = 6,
    data_offset: int = 5,
    tcp_options: bytes = b"",
    payload_length: int | None = None,
) -> bytes:
    eth = _INPUT_DST + _INPUT_SRC + _ETH_IPV6.to_bytes(2, "big")
    src_bytes = IPv6Address(src).packed
    dst_bytes = IPv6Address(dst).packed
    tcp_zero = (
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            0x01020304,
            0x05060708,
            (data_offset & 0xF) << 4,
            0x18,
            0x4000,
            0,
            0,
        )
        + tcp_options
    )
    segment_zero = tcp_zero + payload
    csum = _tcp_checksum_v6(src_bytes, dst_bytes, segment_zero) ^ (corrupt_checksum & 0xFFFF)
    segment = tcp_zero[:16] + csum.to_bytes(2, "big") + tcp_zero[18:] + payload
    declared_len = len(segment) if payload_length is None else payload_length
    ipv6 = struct.pack(
        "!IHBB16s16s",
        (version & 0xF) << 28,
        declared_len,
        _TCP_PROTO,
        hop_limit,
        src_bytes,
        dst_bytes,
    )
    return eth + ipv6 + segment + padding


def _expected_edit(frame: bytes) -> bytes:
    buf = bytearray(frame)
    payload_length = int.from_bytes(buf[18:20], "big")
    buf[21] -= 1
    buf[56:58] = _NEW_DST_PORT.to_bytes(2, "big")
    buf[70:72] = b"\x00\x00"
    tcp_end = 54 + payload_length
    csum = _tcp_checksum_v6(bytes(buf[22:38]), bytes(buf[38:54]), bytes(buf[54:tcp_end]))
    buf[70:72] = csum.to_bytes(2, "big")
    return bytes(buf)


def _extension_header_frame() -> bytes:
    eth = _INPUT_DST + _INPUT_SRC + _ETH_IPV6.to_bytes(2, "big")
    src_bytes = IPv6Address("2001:db8::1").packed
    dst_bytes = IPv6Address("2001:db8::2").packed
    frag_ext = struct.pack("!BBHI", _TCP_PROTO, 0, 0, 0x11223344)
    tcp_zero = struct.pack("!HHIIBBHHH", 44321, 443, 1, 2, 0x50, 0x18, 0x4000, 0, 0)
    csum = _tcp_checksum_v6(src_bytes, dst_bytes, tcp_zero)
    tcp = tcp_zero[:16] + csum.to_bytes(2, "big") + tcp_zero[18:]
    ipv6 = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(frag_ext) + len(tcp),
        _FRAG_EXT,
        64,
        src_bytes,
        dst_bytes,
    )
    return eth + ipv6 + frag_ext + tcp


def _ipv6_udp_frame() -> bytes:
    eth = _INPUT_DST + _INPUT_SRC + _ETH_IPV6.to_bytes(2, "big")
    src_bytes = IPv6Address("2001:db8::1").packed
    dst_bytes = IPv6Address("2001:db8::2").packed
    payload = b"udp6"
    length = 8 + len(payload)
    udp_zero = struct.pack("!HHHH", 5353, 53, length, 0) + payload
    pseudo = struct.pack("!16s16sI3xB", src_bytes, dst_bytes, length, _UDP_PROTO)
    csum = checksum(pseudo + udp_zero) or 0xFFFF
    udp = struct.pack("!HHHH", 5353, 53, length, csum) + payload
    ipv6 = struct.pack("!IHBB16s16s", 0x60000000, length, _UDP_PROTO, 64, src_bytes, dst_bytes)
    return eth + ipv6 + udp


def cases() -> list[tuple[str, bytes, int | None, bytes | None]]:
    """Return (label, input_frame_bytes, expected_port_or_None, expected_output_bytes_or_None)."""

    def forwarded(label: str, frame: bytes) -> tuple[str, bytes, int, bytes]:
        return (label, frame, 2, _expected_edit(frame))

    return [
        forwarded("zero_payload_hop_2", _ipv6_tcp_frame(hop_limit=2, payload=b"")),
        forwarded("odd_payload_hop_64", _ipv6_tcp_frame(hop_limit=64, payload=b"odd-payload")),
        forwarded("even_payload_hop_255", _ipv6_tcp_frame(hop_limit=255, payload=b"even-bytes!!")),
        forwarded(
            "zero_payload_nonzero_padding",
            _ipv6_tcp_frame(hop_limit=10, payload=b"", padding=bytes(range(0xA1, 0xA9))),
        ),
        forwarded(
            "odd_payload_nonzero_padding",
            _ipv6_tcp_frame(hop_limit=32, payload=b"abc", padding=b"\xfe\xed\xba\xbe\x11"),
        ),
        forwarded(
            "wrong_checksum_repaired",
            _ipv6_tcp_frame(
                hop_limit=16,
                src_port=50001,
                dst_port=80,
                payload=b"repair-me",
                padding=b"\xde\xad",
                corrupt_checksum=0x1234,
            ),
        ),
        ("hop_limit_1_drop", _ipv6_tcp_frame(hop_limit=1, payload=b"ttl1"), None, None),
        ("hop_limit_0_drop", _ipv6_tcp_frame(hop_limit=0, payload=b""), None, None),
        ("extension_header_drop", _extension_header_frame(), None, None),
        ("truncated_tcp_header_drop", _ipv6_tcp_frame(hop_limit=64, payload=b"")[:60], None, None),
        (
            "truncated_tcp_payload_drop",
            _ipv6_tcp_frame(hop_limit=64, payload=b"", payload_length=40),
            None,
            None,
        ),
        (
            "tcp_options_drop",
            _ipv6_tcp_frame(hop_limit=64, data_offset=6, tcp_options=b"\x01\x01\x01\x00"),
            None,
            None,
        ),
        ("bad_ipv6_version_drop", _ipv6_tcp_frame(hop_limit=64, version=4), None, None),
        ("ipv6_udp_drop", _ipv6_udp_frame(), None, None),
    ]


class IPv6EditTests(ProgramTest):
    def test_cases_oracle_invariants(self):
        rows = cases()
        self.assertEqual(len(rows), len({label for label, _, _, _ in rows}))
        for label, frame, port, expected in rows:
            with self.subTest(case=label):
                self.assertTrue(60 <= len(frame) <= 1514, f"len={len(frame)}")
                if port is None:
                    self.assertIsNone(expected)
                    continue
                self.assertEqual(port, 2)
                self.assertIsNotNone(expected)
                self.assertEqual(len(expected), len(frame))
                self.assertEqual(expected[21], frame[21] - 1)
                self.assertEqual(int.from_bytes(expected[56:58], "big"), _NEW_DST_PORT)
                payload_length = int.from_bytes(expected[18:20], "big")
                tcp_end = 54 + payload_length
                self.assertEqual(expected[tcp_end:], frame[tcp_end:])
                self.assertEqual(
                    _tcp_checksum_v6(expected[22:38], expected[38:54], expected[54:tcp_end]),
                    0,
                )

    def test_ipv6_edits_cli_and_build(self):
        self.source(SOURCE)
        report = check(self.path)
        self.assertIn(["ethernet", "ipv6", "tcp"], report["parser"]["paths"])
        build(self.path, self.out)

        rows = cases()
        proc = cli(
            "simulate", self.path, stdin="".join(frame.hex() + "\n" for _, frame, _, _ in rows)
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        outputs = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(outputs), len(rows))
        for (label, _, port, expected), actual in zip(rows, outputs, strict=True):
            with self.subTest(case=label):
                if port is None:
                    self.assertEqual(actual, {"decision": "drop", "port": None, "frame_hex": None})
                else:
                    self.assertEqual(
                        actual,
                        {"decision": "send", "port": port, "frame_hex": expected.hex()},
                    )


if __name__ == "__main__":
    unittest.main()
