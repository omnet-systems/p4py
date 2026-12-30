"""Behavior needed at the boundaries of the public compiler and simulator."""

import json
from enum import IntEnum

from support import EXAMPLES, ROOT, ProgramTest, cli, example

from p4py import Counter, Error, Session, build, send


class ReleaseTests(ProgramTest):
    def test_each_vector_on_a_fresh_session_and_cli(self):
        vectors = json.loads((ROOT / "tests/vectors.json").read_text())
        config = self.root / "entries.json"
        for number, row in enumerate(vectors):
            with self.subTest(index=number, program=row["program"]):
                session = Session(example(row["program"]).receive)
                session.install(row["entries"])
                result = session.process(bytes.fromhex(row["frame_hex"]), ingress=row["ingress"])
                self.assertEqual(result.to_dict(), row["expected"])
                config.write_text(json.dumps(row["entries"]))
                proc = cli(
                    "simulate",
                    EXAMPLES / (row["program"] + ".py"),
                    "--entries",
                    config,
                    "--ingress",
                    str(row["ingress"]),
                    stdin=row["frame_hex"] + "\n",
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout), row["expected"])

    def test_registration_freezes_code_of_reachable_definitions(self):
        def port():
            return 1

        def updated():
            return 2

        def receive(packet):
            return send(port())

        session = Session(receive)
        self.assertEqual(session.process(bytes(60)).port, 1)
        port.__code__ = updated.__code__
        with self.assertRaises(Error) as exc:
            session.process(bytes(60))
        self.assertEqual(exc.exception.code, "E101")

    def test_integer_enum_counter_indices(self):
        class Kind(IntEnum):
            BLUE = 1

        by_kind = Counter(size=2)

        def receive(packet):
            by_kind.count(Kind.BLUE)
            return send(1)

        session = Session(receive)
        self.assertEqual(session.process(bytes(60)).port, 1)
        self.assertEqual(session.resources["by_kind"].values(), (0, 1))

    def test_exponential_expression_is_rejected_with_source(self):
        # Reusing both operands doubles generated work on every iteration.
        self.program("""
            mask = frame.ingress
            for i in range(14):
                mask = mask & mask
            return send(mask)
        """)
        self.rejected("E301")

    def test_resource_names_have_disjoint_symbols(self):
        self.source(COLLISIONS)
        report = build(self.path, self.out)
        first, second, counter = report["resources"]
        self.assertEqual(
            [r["id"] for r in (first, second, counter)], ["fib", "fib_next", "fib_hit"]
        )
        self.assertNotEqual(first["action"], counter["symbol"])
        fields = (self.out / "program.p4").read_text().split("struct metadata_t {")[1].split("}")[0]
        declarations = [line.split()[-1] for line in fields.splitlines() if line.strip()]
        self.assertEqual(len(declarations), len(set(declarations)))

    def test_invalid_custom_layout_attribute(self):
        self.program(
            "return send(1)",
            prelude="""from p4py import protocol, u8
@protocol
class Trace:
    layout: u8""",
        )
        self.rejected("E101")


COLLISIONS = """from p4py import Map, MAC, Port, Counter, run, send, drop
from dataclasses import dataclass

@dataclass
class First:
    next_port: Port

@dataclass
class Second:
    port: Port

fib = Map[MAC, First](capacity=1)
fib_next = Map[MAC, Second](capacity=1)
fib_hit = Counter(size=1)

def receive(frame):
    first = fib.get(frame.ethernet.dst)
    second = fib_next.get(frame.ethernet.src)
    if first is None or second is None: return drop()
    fib_hit.count(0)
    if second.port == 2: return send(first.next_port)
    return drop()

if __name__ == "__main__": run(receive)
"""


class ExpressionTests(ProgramTest):
    def test_tuple_and_match_require_representable_subtraction(self):
        cases = [
            "if ip.ttl - ip.protocol in (1, 255): return drop()",
            "if ip.ttl - ip.protocol not in (1, 255): return drop()",
            "match ip.ttl - ip.protocol:\n    case 255: return drop()\n    case _: return send(1)",
        ]
        for branch in cases:
            with self.subTest(branch=branch):
                self.program(
                    "ip = frame.ipv4\nif ip is None: return drop()\n" + branch + "\nreturn send(1)"
                )
                error = self.rejected("E102")
                self.assertIn("[-255, 255]", error.message)

    def test_private_name_resolution_in_methods(self):
        self.source("""
            from p4py import run, send
            __PORT = 1
            class Switch:
                def receive(self, packet):
                    return send(__PORT)

            receive = Switch().receive
            if __name__ == "__main__": run(receive)
        """)
        self.rejected("E101")
        self.source(self.path.read_text().replace("__PORT = 1", "__PORT = 1\n_Switch__PORT = 2"))
        build(self.path, self.out)
        self.assertIn("egress_spec = 2", (self.out / "program.p4").read_text())
        result = cli("simulate", self.path, stdin="00" * 60 + "\n")
        self.assertEqual(json.loads(result.stdout)["port"], 2)

    def test_private_local_before_assignment_does_not_load_a_global(self):
        self.source("""
            from p4py import run, send
            __port = 1
            class Switch:
                def receive(self, packet):
                    if packet.ingress == 2:
                        __port = 2
                    return send(__port)

            receive = Switch().receive
            if __name__ == "__main__": run(receive)
        """)
        self.rejected("E101")

    def test_record_field_reads_do_not_dispatch_to_dynamic_attributes(self):
        self.program(
            """
            route = entries.get(frame.ethernet.dst)
            if route is None: return drop()
            return send(route.port)
        """,
            prelude="""from dataclasses import dataclass
from p4py import MAC, Map, Port

@dataclass
class Route:
    port: Port
    def __getattribute__(self, name):
        if name == "port": return 3
        return object.__getattribute__(self, name)

entries = Map[MAC, Route](capacity=1)
entries[MAC('02:00:00:00:00:01')] = Route(2)
""",
        )
        self.rejected("E101")


IPV6_TABLE = """from ipaddress import IPv6Address, IPv6Network
from p4py import Map, drop, run, send, u9

allowed = IPv6Network("2001:db8::/64")
peers = Map[IPv6Address, u9](capacity=4)

def route(packet):
    ip = packet.ipv6
    if ip is None or ip.src not in allowed:
        return drop()
    port = peers.get(ip.dst)
    if port is None or port >= 511:
        return drop()
    return send(port)

if __name__ == "__main__": run(route)
"""


def addresses():
    from ipaddress import IPv6Address

    from layer_cases import v6

    hit = v6(59, b"")
    other = IPv6Address("2001:db8:1::1").packed
    miss = hit[:38] + other + hit[54:]
    forbidden = hit[:22] + other + hit[38:]
    return hit, miss, forbidden


class AddressTests(ProgramTest):
    def test_full_width_lookup_and_network_membership(self):
        self.source(IPV6_TABLE)
        hit, miss, forbidden = addresses()
        config = self.root / "entries.json"
        for value, expected in ((0, 0), (2, 2), (511, None)):
            config.write_text(json.dumps({"peers": {"2001:db8::ff": value}}))
            result = cli(
                "simulate",
                self.path,
                "--entries",
                config,
                stdin="".join(frame.hex() + "\n" for frame in (hit, miss, forbidden)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                [json.loads(line)["port"] for line in result.stdout.splitlines()],
                [expected, None, None],
            )
