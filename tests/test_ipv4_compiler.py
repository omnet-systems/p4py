"""Validate both sides of packet-dependent branches and helper specializations."""

import json

from support import EXAMPLES, ProgramTest, cli

from p4py import build, check


class IPv4AnalysisTests(ProgramTest):
    def test_ipv4_router_profile_and_record_order(self):
        entries = {
            "routes": {
                "192.0.2.0/24": {
                    "next_hop": "02:00:00:00:00:02",
                    "src": "02:00:00:00:00:01",
                    "port": 2,
                }
            }
        }
        report = build(EXAMPLES / "ipv4_router.py", self.out, entries=entries)
        self.assertEqual(report["parser"]["max_bytes"], 34)
        self.assertIn(["ethernet", "ipv4"], report["parser"]["paths"])
        self.assertEqual(report["checksums"], {"verify": [], "update": ["ipv4"]})
        (table,) = report["resources"]
        self.assertEqual((table["kind"], table["key_bits"], table["action_bits"]), ("lpm", 32, 105))
        self.assertEqual([p["name"] for p in table["parameters"]], ["port", "src", "next_hop"])
        (row,) = json.loads((self.out / "entries.json").read_text())["entries"]
        self.assertEqual(row["key"], "0xc0000200/24")
        self.assertEqual(row["parameters"], [2, 0x020000000001, 0x020000000002])

    def test_unsafe_optional_reads_and_writes(self):
        for body in (
            "return send(frame.ipv4.ttl)",
            "ip = frame.ipv4\nif frame.ingress: return drop()\nreturn send(ip.ttl)",
            "if frame.ipv4 is None and frame.ipv4.ttl: return drop()\nreturn send(1)",
            "ip = frame.ipv4\nip.ttl = 2\nreturn drop()",
        ):
            with self.subTest(body=body):
                self.program(body)
                err = self.rejected("E201")
                self.assertIn("IPv4", err.message)
                self.assertIn("None", err.hint)

    def test_unsafe_arithmetic_reports_both_intervals(self):
        for operation, inferred in [
            ("+= 1", "[1, 256]"),
            ("-= 1", "[-1, 254]"),
            ("= 256", "[256, 256]"),
        ]:
            with self.subTest(operation=operation):
                self.program(f"""
                    ip = frame.ipv4
                    if ip is None: return drop()
                    ip.ttl {operation}
                    return send(1)
                """)
                error = self.rejected("E102")
                self.assertIn("[0, 255]", error.message)
                self.assertIn(inferred, error.message)
                self.assertEqual(error.span.line, 6)

    def test_range_aliases_and_short_circuit_both_directions(self):
        for guard, update in [
            ("ip is not None and ip.ttl < 255", "alias.ttl += 1"),
            ("ip is not None and ip.ttl > 0", "alias.ttl -= 1"),
            ("ip is not None and 0 < ip.ttl", "alias.ttl = ip.ttl - 1"),
            ("not (ip is None or ip.ttl <= 5)", "alias.ttl = ip.ttl - 5"),
        ]:
            with self.subTest(guard=guard):
                self.program(f"""
                    ip = frame.ipv4
                    alias = ip
                    if {guard}:
                        {update}
                        return send(2)
                    return drop()
                """)
                self.assertEqual(check(self.path)["checksums"]["update"], ["ipv4"])

    def test_reachable_helpers_across_modules_and_nested_early_return(self):
        (self.root / "actions.py").write_text("""from p4py import send, drop
def forward(pkt, layer, port):
    if layer.ttl < 3:
        return drop()
    layer.ttl -= 2
    return send(port)
""")
        self.program(
            """
            ip = frame.ipv4
            if ip is None: return drop()
            return forward(frame, ip, PORT)
        """,
            prelude="from actions import forward\nPORT = 2",
        )
        build(self.path, self.out)
        spans = json.loads((self.out / "source-map.json").read_text())["mappings"]
        self.assertIn("actions.py", {s["source"]["file"] for s in spans})
        self.assertIn("policy.py", {s["source"]["file"] for s in spans})

    def test_helper_with_branch_returns_a_scalar(self):
        self.program(
            "port = choose(frame)\nreturn send(port)",
            prelude="""
def choose(p):
    if p.ingress == 0:
        return 2
    return 1
""",
        )
        self.assertEqual(check(self.path)["parser"]["max_bytes"], 14)

    def test_cycle_fails_with_call_chain(self):
        self.program(
            "return first(frame)",
            prelude="""
def first(p): return second(p)
def second(p): return first(p)
""",
        )
        err = self.rejected("E101")
        self.assertIn("handle -> first -> second -> first", err.message)

    def test_hidden_method_mutation_is_not_compiled(self):
        self.program(
            "return policy.choose(frame)",
            prelude="""
class Policy:
    value = 1
    def choose(self, pkt):
        self.value += 1
        return send(self.value)
policy = Policy()
""",
        )
        err = self.rejected("E101")
        self.assertIn("choose", err.message)

    def test_static_receiver_and_closure_specialization(self):
        self.source("""
            from p4py import run, send
            def make(port):
                def choose(pkt):
                    return send(port)
                return choose
            policy = make(7)
            if __name__ == "__main__":
                run(policy)
        """)
        result = cli("simulate", self.path, stdin="00" * 14 + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["port"], 7)

    def test_bad_entries_are_rejected_before_simulation(self):
        from p4py import Error

        for row in (
            {"port": 511, "src": "00:00:00:00:00:00", "next_hop": "02:00:00:00:00:01"},
            {"port": 1},
            {"port": 2, "src": "bad", "next_hop": "bad"},
            None,
        ):
            with self.subTest(row=row):
                with self.assertRaises(Error) as err:
                    build(
                        EXAMPLES / "ipv4_router.py",
                        self.out,
                        entries={"routes": {"0.0.0.0/0": row}},
                    )
                self.assertEqual(err.exception.code, "E102")
                self.assertFalse(self.out.exists())

    def test_signed_intermediate_cannot_wrap_in_a_condition(self):
        self.program("""
            ip = frame.ipv4
            if ip is None: return drop()
            if ip.ttl - 1 < 1: return drop()
            return send(1)
        """)
        error = self.rejected("E102")
        self.assertIn("[-1, 254]", error.message)

    def test_session_rejects_rebound_closure(self):
        from p4py import Error, Session, send

        port = 1

        def choose(packet):
            return send(port)

        session = Session(choose)
        port = 2
        with self.assertRaises(Error) as caught:
            session.process(bytes(60))
        self.assertEqual(caught.exception.code, "E101")

    def test_session_rejects_changed_method_configuration(self):
        from p4py import Error, Session, send

        class Policy:
            port = 1

            def handle(self, packet):
                return send(self.port)

        policy = Policy()
        session = Session(policy.handle)
        policy.port = 2
        with self.assertRaises(Error) as caught:
            session.process(bytes(60))
        self.assertEqual(caught.exception.code, "E101")
