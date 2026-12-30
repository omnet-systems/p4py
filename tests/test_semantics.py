"""Cross-module identity and snapshots at the callback boundary."""

import json

from support import ProgramTest, cli

from p4py import Error, Session, build, check, send

SAVED_VLAN = """from p4py import Ethernet, VLAN, drop, run, send

def receive(p):
    kind = p.ethernet.ethertype
    old = p.vlan
    if old is not None:
        return drop()
    p.insert_after(Ethernet, VLAN(vid=100))
    if p.ethernet.ethertype != 0x8100: return drop()
    if p.vlan is None or p.vlan.vid != 100: return drop()
    if old is None and kind == 0x0800: return send(1)
    return send(2)

if __name__ == "__main__": run(receive)
"""

SAVED_REMOVE = """from p4py import drop, run, send

def receive(p):
    if p.vlan is None: return drop()
    vid = p.vlan.vid
    had_inner = p.vlans[1] is not None
    p.remove(p.vlan)
    if p.vlans[1] is not None: return drop()
    if had_inner and p.vlan is not None and vid == 100 and p.vlan.vid == 42: return send(1)
    if not had_inner and p.vlan is None and p.ethernet.ethertype == 0x0800: return send(2)
    return drop()

if __name__ == "__main__": run(receive)
"""

COUNTER_MODULE = """from p4py import Counter, u8
hits = Counter(size=2)

def tally():
    hits.count(u8(1))
"""

COUNTER_IMPORT = """from support_counter import hits as traffic, tally
from p4py import run, send

def receive(packet):
    traffic.count(1)
    tally()
    return send(1)

if __name__ == "__main__": run(receive)
"""

IMPOSSIBLE = """from p4py import run, send, drop

def receive(p):
    if p.ipv4 is None: return drop()
    impossible = p.ipv4.ttl == -1
    if impossible == True: return send(1)
    return send(2)

if __name__ == "__main__": run(receive)
"""


class IdentityTests(ProgramTest):
    def test_alias_across_modules_uses_one_counter(self):
        (self.root / "support_counter.py").write_text(COUNTER_MODULE)
        self.source(COUNTER_IMPORT)
        self.assertEqual([r["id"] for r in check(self.path)["resources"]], ["traffic"])
        result = cli("simulate", self.path, stdin="00" * 60 + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["port"], 1)

    def test_subclass_and_instance_overrides_are_not_hardware_primitives(self):
        for code in (
            "class Dynamic(Map):\n    def get(self, key): return 3\nports = Dynamic[MAC, Port](capacity=3)",
            "ports = Map[MAC, Port](capacity=3)\nports.get = lambda k: 3",
        ):
            self.program(
                """
                port = ports.get(frame.ethernet.dst)
                if port is None: return drop()
                return send(port)
            """,
                prelude="from p4py import MAC, Map, Port\n" + code,
            )
            self.rejected("E101")

    def test_internal_metadata_cannot_be_read(self):
        self.program("return send(frame.vlans.generation)")
        self.rejected("E101")

    def test_scoped_ipv6_address_has_no_wire_value(self):
        self.program(
            """
            ip = frame.ipv6
            if ip is None: return drop()
            if ip.src == S: return send(1)
            return send(2)
        """,
            prelude='from ipaddress import IPv6Address\nS = IPv6Address("fe80::1%eth0")',
        )
        self.rejected("E102")

    def test_static_method_binding_cannot_be_replaced(self):
        class Policy:
            def pick(self):
                return 1

        policy = Policy()

        def receive(packet):
            return send(policy.pick())

        session = Session(receive)
        self.assertEqual(session.process(bytes(60)).port, 1)
        Policy.pick = lambda self: 9
        with self.assertRaises(Error):
            session.process(bytes(60))

    def test_record_class_constant_is_stable(self):
        self.program(
            """
            item = ports.get(frame.ethernet.dst)
            if item is None: return drop()
            return send(item.BACKUP)
        """,
            prelude="""from dataclasses import dataclass
from p4py import Map, MAC, Port
@dataclass
class Record:
    port: Port
    BACKUP = 7

ports = Map[MAC, Record](capacity=1)
ports[MAC('00:00:00:00:00:00')] = Record(2)
""",
        )
        result = cli("simulate", self.path, stdin="00" * 60 + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["port"], 7)

    def test_python_views_and_earlier_values(self):
        from layer_cases import tagged
        from router_vectors import ipv4_frame

        frame = ipv4_frame()
        single, double = tagged(frame, 100), tagged(tagged(frame, 42), 100)
        for source, data, port, want in [
            (SAVED_VLAN, frame, 1, single),
            (SAVED_REMOVE, double, 1, tagged(frame, 42)),
            (SAVED_REMOVE, single, 2, frame),
        ]:
            with self.subTest(depth=len(data)):
                self.source(source)
                build(self.path, self.out)
                proc = cli("simulate", self.path, stdin=data.hex() + "\n")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(
                    json.loads(proc.stdout),
                    {"decision": "send", "port": port, "frame_hex": want.hex()},
                )
