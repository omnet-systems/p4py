"""A separately bound protocol, optional access and contextual integer widths."""

import json

from support import ProgramTest, cli

from p4py import check

CUSTOM = """from p4py import Ethernet, protocol, bind, u3, u5, u16, run, send, drop

@protocol
class Trace:
    priority: u3
    path: u5
    count: u16

bind(Ethernet, Trace, ethertype=0x88b5)

def receive(packet):
    trace = packet.trace
    if trace is None:
        return drop()
    if trace.priority == 5 and trace.count < 65535:
        trace.count += 1
        return send(trace.path)
    return drop()

if __name__ == "__main__":
    run(receive)
"""

DATA = bytes.fromhex("02000000000102000000000288b5a201ff") + bytes(range(43))
OUTPUT = DATA[:15] + b"\x02\x00" + DATA[17:]

TAG_LOOKUP = """from p4py import Ethernet, MAC, Map, VLAN, drop, run, send, u1, u3, u12

tags = Map[MAC, u12](capacity=4)

def handle(p):
    if p.vlan is not None:
        return drop()
    vid = tags.get(p.ethernet.dst)
    if vid is None:
        return drop()
    p.insert_after(Ethernet, VLAN(vid=vid, priority=u3(5), dei=u1(1)))
    return send(2)

if __name__ == "__main__":
    run(handle)
"""


class ProtocolBindingTests(ProgramTest):
    def test_wire_order_edits_and_truncation(self):
        self.source(CUSTOM)
        report = check(self.path)
        self.assertEqual(report["parser"]["max_bytes"], 17)
        self.assertIn(["ethernet", "trace"], report["parser"]["paths"])
        inputs = [
            DATA,
            DATA[:16],
            DATA[:15] + b"\xff\xff" + DATA[17:],
            DATA[:12] + b"\x88\xb6" + DATA[14:],
        ]
        result = cli("simulate", self.path, stdin="".join(data.hex() + "\n" for data in inputs))
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(rows[0], {"decision": "send", "port": 2, "frame_hex": OUTPUT.hex()})
        self.assertEqual([row["decision"] for row in rows[1:]], ["drop"] * 3)

    def test_invalid_layout_and_duplicate_discriminators(self):
        declaration = "bind(Ethernet, Trace, ethertype=0x88b5)"
        invalid = [
            CUSTOM.replace("path: u5", "path: u3"),
            CUSTOM.replace("path: u5", "path: int"),
            CUSTOM.replace("0x88b5", "0x0800"),
            CUSTOM.replace(declaration, declaration + "\n" + declaration),
            CUSTOM.replace("bind(Ethernet,", "bind(Trace,"),
        ]
        for program in invalid:
            with self.subTest(program=program):
                self.source(program)
                self.rejected("E101")

    def test_unchecked_custom_header(self):
        self.source(CUSTOM.replace("if trace is None:", "if packet.ingress == 7:"))
        self.rejected("E201")

    def test_explicit_width_map_and_guarded_narrowing(self):
        self.program(
            """
            value = ports.get(frame.ethernet.dst)
            if value is None:
                return drop()
            return send(value)
        """,
            prelude="""from p4py import MAC, Map, u3
ports = Map[MAC, u3](capacity=1)
ports[MAC('02:00:00:00:00:01')] = 7""",
        )
        (table,) = check(self.path)["resources"]
        self.assertEqual(table["action_bits"], 3)
        proc = cli("simulate", self.path, stdin=DATA.hex() + "\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["port"], 7)
        self.program("return send(u3(frame.ingress))", prelude="from p4py import u3")
        self.rejected("E102")

    def test_vlan_constructor_and_unsafe_edits(self):
        from p4py import VLAN

        for bad in (-1, 4096, True):
            with self.assertRaises((TypeError, ValueError)):
                VLAN(vid=bad)
        self.program(
            """
            if frame.vlan is not None: return drop()
            frame.insert_after(Ethernet, VLAN(vid=4096))
            return send(2)
        """,
            prelude="from p4py import Ethernet, VLAN",
        )
        self.rejected("E102")

    def test_vlan_fields_accept_checked_widths_and_optional_lookups(self):
        from layer_cases import tagged

        self.source(TAG_LOOKUP)
        entries = self.root / "tags.json"
        for vid in (0, 100, 4095):
            entries.write_text(json.dumps({"tags": {"02:00:00:00:00:01": vid}}))
            result = cli("simulate", self.path, "--entries", entries, stdin=DATA.hex() + "\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = tagged(DATA, 0xB000 | vid)
            self.assertEqual(json.loads(result.stdout)["frame_hex"], expected.hex())
        self.source(TAG_LOOKUP.replace("    if vid is None:\n        return drop()\n", ""))
        self.rejected("E201")
        self.source(TAG_LOOKUP.replace("u12", "u13"))
        self.rejected("E102")
        self.source(TAG_LOOKUP.replace("u1(1)", "True"))
        self.rejected("E102")
