"""Transport reads guarded by a particular IP family must stay on that path."""

import json
import struct

from layer_cases import v6
from router_vectors import checksum, ipv4_frame
from support import ProgramTest, cli
from test_ipv6_edits import cases

from p4py import build, check

POLICY = """from p4py import drop, run, send

def receive(p):
    if p.ipv4 is not None:
        if p.udp is not None:
            return send(2)
        return send(1)
    ip = p.ipv6
    if ip is None:
        return drop()
    tcp = p.tcp
    if tcp is None:
        return send(2)
    if ip.hop_limit < 2:
        return drop()
    ip.hop_limit -= 1
    tcp.dst_port = 8443
    return send(2)

if __name__ == "__main__":
    run(receive)
"""

DUAL = """from p4py import drop, run, send

def receive(p):
    tcp = p.tcp
    if tcp is None:
        return drop()
    tcp.dst_port = 8443
    return send(1)

if __name__ == "__main__":
    run(receive)
"""


def dual_cases():
    """Alternate families on one pipeline. Derive the expected bytes independently."""
    for payload in (b"odd", b"", b"even"):
        tcp = struct.pack("!HHIIHHHH", 123, 80, 515, 1024, 0x5013, 1024, 0, 0) + payload
        updated = tcp[:2] + struct.pack("!H", 8443) + tcp[4:]
        v4_frame = ipv4_frame(proto=6, payload=tcp)
        v6_frame = v6(6, tcp)
        for frame, start, pseudo in [
            (v4_frame, 34, v4_frame[26:34] + struct.pack("!BBH", 0, 6, len(tcp))),
            (v6_frame, 54, v6_frame[22:54] + struct.pack("!I3xB", len(tcp), 6)),
        ]:
            word = struct.pack("!H", checksum(pseudo + updated))
            result = updated[:16] + word + updated[18:]
            yield frame, frame[:start] + result + frame[start + len(tcp) :]


def mixed_cases():
    udp = struct.pack("!HHHH", 1234, 53, 8, 0)
    # The IP lengths are valid. Only the selected transport is checked.
    v4_opaque = ipv4_frame(proto=6, payload=b"x")
    v6_opaque = v6(17, b"x")
    v4_udp = ipv4_frame(proto=17, payload=udp)
    return [
        ("IPv4 UDP", v4_udp, 2, v4_udp),
        ("opaque IPv4 TCP", v4_opaque, 1, v4_opaque),
        ("opaque IPv6 UDP", v6_opaque, 2, v6_opaque),
        ("short IPv4 UDP", ipv4_frame(proto=17, payload=b"x"), None, None),
        ("short IPv6 TCP", v6(6, b"x"), None, None),
        *cases()[:2],
    ]


class ParsePathTests(ProgramTest):
    def test_unconditional_tcp_access_preserves_both_families(self):
        paths = check(self.source(DUAL))["parser"]["paths"]
        for family in ("ipv4", "ipv6"):
            self.assertIn(["ethernet", family, "tcp"], paths)
        rows = list(dual_cases())
        result = cli("simulate", self.path, stdin="".join(f.hex() + "\n" for f, _ in rows))
        self.assertEqual(result.returncode, 0, result.stderr)
        for (_, expected), line in zip(rows, result.stdout.splitlines(), strict=True):
            self.assertEqual(
                json.loads(line), {"decision": "send", "port": 1, "frame_hex": expected.hex()}
            )

    def test_mixed_transport_inference_and_serialization(self):
        report = build(self.source(POLICY), self.out)
        paths = report["parser"]["paths"]
        self.assertIn(["ethernet", "ipv4", "udp"], paths)
        self.assertIn(["ethernet", "ipv6", "tcp"], paths)
        self.assertNotIn(["ethernet", "ipv4", "tcp"], paths)
        self.assertNotIn(["ethernet", "ipv6", "udp"], paths)
        rows = mixed_cases()
        result = cli("simulate", self.path, stdin="".join(f.hex() + "\n" for _, f, _, _ in rows))
        self.assertEqual(result.returncode, 0, result.stderr)
        for (label, _, port, output), line in zip(rows, result.stdout.splitlines(), strict=True):
            with self.subTest(label=label):
                data = json.loads(line)
                self.assertEqual(data["port"], port)
                self.assertEqual(data["frame_hex"], output.hex() if output else None)

    def test_negative_family_guard(self):
        self.program("""
            if frame.ipv6 is not None: return send(1)
            if frame.tcp is not None: return send(2)
            return drop()
        """)
        paths = check(self.path)["parser"]["paths"]
        self.assertIn(["ethernet", "ipv4", "tcp"], paths)
        self.assertNotIn(["ethernet", "ipv6", "tcp"], paths)

    def test_no_transport_if_both_families_were_excluded(self):
        self.program("""
            if frame.ipv4 is not None or frame.ipv6 is not None: return drop()
            if frame.udp is None: return send(1)
            return send(2)
        """)
        report = build(self.path, self.out)
        self.assertFalse(any("udp" in path for path in report["parser"]["paths"]))
        self.assertNotIn("hdr.udp", (self.out / "program.p4").read_text())
