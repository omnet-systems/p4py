import json

from layer_cases import DISPATCH, REMOVE_TAG, layer_cases, tagged
from router_vectors import ipv4_frame
from support import EXAMPLES, ProgramTest, cli

from p4py import check


class LayerTests(ProgramTest):
    def test_fixed_profiles(self):
        source = self.source(DISPATCH)
        cases = layer_cases()
        stream = "".join(frame.hex() + "\n" for _, frame, _ in cases)
        result = cli("simulate", source, stdin=stream)
        self.assertEqual(result.returncode, 0, result.stderr)
        for (label, data, port), line in zip(cases, result.stdout.splitlines(), strict=True):
            with self.subTest(case=label):
                self.assertEqual(
                    json.loads(line),
                    {
                        "decision": "drop" if port is None else "send",
                        "port": port,
                        "frame_hex": None if port is None else data.hex(),
                    },
                )

    def test_remove_outer_tag(self):
        frame = ipv4_frame()
        double = tagged(tagged(frame, 99), 42)
        data = [frame, tagged(frame, 100), double]
        proc = cli("simulate", self.source(REMOVE_TAG), stdin="".join(f.hex() + "\n" for f in data))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        results = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(
            [r["frame_hex"] for r in results], [None, frame.hex(), tagged(frame, 99).hex()]
        )

    def test_reject_stale_layer_alias_after_structural_edit(self):
        self.program("""
            old = frame.ethernet
            if frame.vlan is None: return drop()
            frame.remove(frame.vlan)
            if old.ethertype == 0x800: return send(2)
            return send(1)
        """)
        self.rejected("E201")

    def test_reject_unbounded_or_unchecked_stack_index(self):
        for index, code in [("2", "E301"), ("frame.ingress", "E301"), ("1", "E201")]:
            self.program(f"return send(frame.vlans[{index}].vid)")
            self.rejected(code)

    def test_ipv4_address_write_needs_checksum_support(self):
        self.program("""
            ip = frame.ipv4
            if ip is None: return drop()
            ip.src = ip.dst
            return send(1)
        """)
        self.rejected("E301")

    def test_nat_updates_two_checksums_only_on_send(self):
        report = check(EXAMPLES / "nat.py")
        self.assertEqual(report["checksums"]["update"], ["ipv4", "tcp"])
        self.assertEqual(report["checksums"]["verify"], [])

    def test_counter_requires_proof_on_every_path(self):
        prelude = "from p4py import Counter\ntraffic = Counter(size=2)"
        for index in ("frame.ingress", "-1", "2", "True"):
            with self.subTest(index=index):
                self.program(f"traffic.count({index})\nreturn drop()", prelude=prelude)
                self.rejected("E102")
        self.program(
            """
            if frame.ingress >= 2: return drop()
            traffic.count(frame.ingress)
            return send(1)
        """,
            prelude=prelude,
        )
        (counter,) = check(self.path)["resources"]
        self.assertEqual(
            (counter["id"], counter["kind"], counter["size"]), ("traffic", "counter", 2)
        )

    def test_gratuitous_protocol_parsing_is_avoided(self):
        # Invalid IPv4 must remain opaque when only the Ethernet type is read.
        frame = "00" * 12 + "0800" + "00" * 46
        proc = cli("simulate", EXAMPLES / "protocol_dispatch.py", stdin=frame + "\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            json.loads(proc.stdout), {"decision": "send", "port": 1, "frame_hex": frame}
        )
        self.assertEqual(check(EXAMPLES / "protocol_dispatch.py")["parser"]["max_bytes"], 14)
