"""Required BMv2 tests, separate from the tool-free suite. Run from the repo root."""

import json
import os
import platform
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from support import EXAMPLES, ROOT

from p4py import build

PINS = {"p4c-bm2-ss": "1.2.5.20", "simple_switch": "1.15.9"}
VECTORS = json.loads((ROOT / "tests/vectors.json").read_text())
BASELINE = bytes.fromhex(VECTORS[0]["frame_hex"])


class TargetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def pipeline(self, name):
        source = EXAMPLES / f"{name}.py"
        output = self.root / name
        report = build(source, output, verify=True)
        self.assertTrue(report["verified"])
        self.assertEqual(report["compiler"]["exit_code"], 0)
        repeat = self.root / (name + "-second")
        build(source, repeat, verify=True)
        self.assertEqual(
            {p.name: p.read_bytes() for p in output.iterdir()},
            {p.name: p.read_bytes() for p in repeat.iterdir()},
        )
        return output

    def test_01_forwarding(self):
        from switch import Switch

        pipeline = self.pipeline("forwarding")
        with Switch(pipeline) as target:
            target.expect(BASELINE, 1, BASELINE)
            rng = random.Random(20260301)
            for size in [60, 61, 128, 1514]:
                frame = BASELINE[:14] + rng.randbytes(size - 14)
                with self.subTest(size=size, seed=20260301):
                    target.expect(frame, 1, frame)

    def test_02_parser_length_boundary(self):
        # Linux veth rejects packets shorter than 14 bytes before BMv2 sees them.
        from switch import check_pcap

        short = bytes.fromhex(VECTORS[1]["frame_hex"])
        check_pcap(
            self.pipeline("forwarding"),
            [BASELINE, short, BASELINE[:14]],
            {0: [], 1: [BASELINE, BASELINE[:14]], 2: []},
            drops=[1],
        )

    def test_03_same_pipeline_miss_hit_and_zero(self):
        from switch import Switch

        from p4py import table_commands

        output = self.pipeline("ethernet_switch")
        schema = json.loads((output / "resources.json").read_text())["resources"][0]
        native = json.loads((output / "program.json").read_text())
        table = next(
            t for p in native["pipelines"] for t in p["tables"] if t["name"] == schema["table"]
        )
        self.assertEqual(table["match_type"], "exact")
        self.assertEqual(table["max_size"], 4096)
        action = next(a for a in native["actions"] if a["name"] == schema["action"])
        self.assertEqual([param["bitwidth"] for param in action["runtime_data"]], [9])
        populated = self.root / "initial"
        build(EXAMPLES / "ethernet_switch.py", populated, entries=VECTORS[3]["entries"])
        self.assertEqual(
            (output / "program.p4").read_bytes(), (populated / "program.p4").read_bytes()
        )
        with Switch(output) as target:
            target.expect(BASELINE, None)
            (command,) = table_commands(populated)
            response = target.command(command)
            self.assertIn("Entry has been added", response)
            self.assertIn("020000000001", target.command(f"table_dump {schema['table']}"))
            target.expect(BASELINE, 2, BASELINE)
            target.expect(BASELINE[:5] + b"\x33" + BASELINE[6:], None)
            target.command(f"table_modify {schema['table']} {schema['action']} 0 0")
            target.expect(BASELINE, 0, BASELINE)

    def test_04_router(self):
        from router_vectors import ROUTES, ipv4_frame, router_cases
        from switch import Switch

        from p4py import table_commands

        output = self.pipeline("ipv4_router")
        rows = self.root / "router-initial"
        build(EXAMPLES / "ipv4_router.py", rows, entries=ROUTES)
        tables = json.loads((output / "resources.json").read_text())["resources"]
        (table,) = tables
        native = json.loads((output / "program.json").read_text())
        actual = next(
            t for p in native["pipelines"] for t in p["tables"] if t["name"] == table["table"]
        )
        self.assertEqual((actual["match_type"], actual["max_size"]), ("lpm", 65536))
        action = next(a for a in native["actions"] if a["name"] == table["action"])
        self.assertEqual([p["bitwidth"] for p in action["runtime_data"]], [9, 48, 48])
        with Switch(output) as target:
            target.expect(ipv4_frame(), None)
            for command in table_commands(rows):
                self.assertIn("Entry has been added", target.command(command))
            dump = target.command("table_dump " + table["table"])
            self.assertIn("c0000200/24", dump)
            self.assertIn("00000000/0", dump)
            for name, data, port, expected in router_cases():
                with self.subTest(case=name):
                    target.expect(data, port, expected)

    def test_05_arithmetic_and_pre_edit_value(self):
        from router_vectors import ipv4_frame
        from switch import Switch

        source = self.root / "editing.py"
        source.write_text("""from p4py import run, send, drop
def route(pkt):
    ip = pkt.ipv4
    if ip is None: return drop()
    old = ip.ttl
    if old >= 255: return drop()
    ip.ttl = old + 1
    if ip.ttl == 255 and old == 254: return send(2)
    return send(1)
if __name__ == "__main__": run(route)
""")
        build(source, self.root / "edited", verify=True)
        with Switch(self.root / "edited") as target:
            for ttl in (0, 1, 253, 254):
                target.expect(ipv4_frame(ttl=ttl), 2 if ttl == 254 else 1, ipv4_frame(ttl=ttl + 1))
            target.expect(ipv4_frame(ttl=255), None)

    def test_06_seven_remaining_programs(self):
        from protocol_vectors import ENTRIES, protocol_cases
        from switch import Switch

        from p4py import table_commands

        fixtures = protocol_cases()
        self.assertEqual(
            set(fixtures),
            {"arp", "ecmp", "firewall", "nat", "protocol_dispatch", "telemetry", "vlan"},
        )
        for program, cases in sorted(fixtures.items()):
            with self.subTest(program=program):
                output = self.pipeline(program)
                commands = []
                if program in ENTRIES:
                    rows = self.root / (program + "-entries")
                    build(EXAMPLES / f"{program}.py", rows, entries=ENTRIES[program])
                    commands = table_commands(rows)
                with Switch(output) as target:
                    for command in commands:
                        self.assertIn("Entry has been added", target.command(command))
                    if program == "telemetry":
                        self.assertEqual(target.counters("p4py_traffic", 2), [0, 0])
                    for label, data, port, expected in cases:
                        with self.subTest(case=label):
                            target.expect(data, port, expected)
                    if program == "telemetry":
                        self.assertEqual(target.counters("p4py_traffic", 2), [1, 2])

    def test_07_protocol_profiles(self):
        from layer_cases import DISPATCH, layer_cases
        from switch import Switch, check_pcap

        source = self.root / "layers.py"
        source.write_text(DISPATCH)
        build(source, self.root / "layers", verify=True)
        cases = layer_cases()
        # Linux removes an incomplete VLAN before the veth peer can see it.
        # Feed the entire set, including incomplete tags, via the PCAP backend.
        check_pcap(
            self.root / "layers",
            [row[1] for row in cases],
            {p: [data for _, data, port in cases if port == p] for p in range(3)},
            drops=[i for i, (_, _, port) in enumerate(cases) if port is None],
        )
        with Switch(self.root / "layers") as target:
            for label, data, port in cases:
                if data[12:14] == b"\x81\x00" and len(data) < 18:
                    continue  # Already covered via PCAP above.
                with self.subTest(case=label):
                    target.expect(data, port, data if port is not None else None)

    def test_08_remove_vlan(self):
        from layer_cases import REMOVE_TAG, tagged
        from router_vectors import ipv4_frame
        from switch import Switch

        source = self.root / "remove.py"
        source.write_text(REMOVE_TAG)
        build(source, self.root / "remove", verify=True)
        with Switch(self.root / "remove") as target:
            data = ipv4_frame()
            one = tagged(data, 42)
            target.expect(one, 1, data)
            target.expect(tagged(one, 100), 1, one)
            target.expect(data, None)

    def test_09_nat_checksum_differential(self):
        from differential import nat_cases
        from protocol_vectors import ENTRIES
        from switch import Switch

        from p4py import table_commands

        output = self.root / "nat"
        build(EXAMPLES / "nat.py", output, verify=True, entries=ENTRIES["nat"])
        with Switch(output) as target:
            for command in table_commands(output):
                self.assertIn("Entry has been added", target.command(command))
            for label, frame, expected in nat_cases():
                with self.subTest(case=label):
                    target.expect(frame, 1, expected)

    def test_10_telemetry_after_parser_failure(self):
        from router_vectors import ipv4_frame
        from switch import Switch

        output = self.pipeline("telemetry")
        with Switch(output) as target:
            target.expect(ipv4_frame(), 1, ipv4_frame())
            target.expect(ipv4_frame()[:33], None)
            target.expect(ipv4_frame()[:14] + bytes(46), None)
            self.assertEqual(target.counters("p4py_traffic", 2), [0, 1])

    def test_11_custom_protocol(self):
        from switch import Switch
        from test_custom import CUSTOM, DATA, OUTPUT

        source = self.root / "custom.py"
        source.write_text(CUSTOM)
        output = self.root / "custom"
        build(source, output, verify=True)
        with Switch(output) as target:
            target.expect(DATA, 2, OUTPUT)
            target.expect(DATA[:16], None)
            target.expect(DATA[:15] + b"\xff\xff" + DATA[17:], None)
            target.expect(DATA[:12] + b"\x88\xb6" + DATA[14:], None)

    def test_12_constant_loop_and_enum_dispatch(self):
        from switch import Switch
        from test_subset import POLICY, kind_frame

        source = self.root / "selection.py"
        source.write_text(POLICY)
        output = self.root / "selection"
        build(source, output, verify=True)
        with Switch(output) as target:
            for key, port in [(0x800, 1), (0x86DD, 2), (0x88B5, None)]:
                frame = kind_frame(key)
                target.expect(frame, port, frame if port else None)

    def test_13_vlan_saved_values(self):
        from layer_cases import tagged
        from router_vectors import ipv4_frame
        from switch import Switch
        from test_semantics import SAVED_REMOVE, SAVED_VLAN

        data = ipv4_frame()
        single = tagged(data, 100)
        inner = tagged(data, 42)
        double = tagged(inner, 100)
        for program, rows in [
            (SAVED_VLAN, [(data, 1, single), (single, None, None)]),
            (SAVED_REMOVE, [(single, 2, data), (double, 1, inner)]),
        ]:
            source = self.root / "links.py"
            source.write_text(program)
            out = self.root / "links"
            build(source, out, verify=True)
            with Switch(out) as target:
                for frame, port, expected in rows:
                    with self.subTest(size=len(frame)):
                        target.expect(frame, port, expected)

    def test_14_impossible_negative_comparison(self):
        from router_vectors import ipv4_frame
        from switch import Switch
        from test_semantics import IMPOSSIBLE

        source, output = self.root / "negative.py", self.root / "negative"
        source.write_text(IMPOSSIBLE)
        build(source, output, verify=True)
        with Switch(output) as target:
            data = ipv4_frame(ttl=255)
            target.expect(data, 2, data)

    def test_15_same_counter_across_modules(self):
        from switch import Switch
        from test_semantics import COUNTER_IMPORT, COUNTER_MODULE

        (self.root / "support_counter.py").write_text(COUNTER_MODULE)
        source = self.root / "counting.py"
        source.write_text(COUNTER_IMPORT)
        out = self.root / "counting"
        build(source, out, verify=True)
        with Switch(out) as target:
            target.expect(BASELINE, 1, BASELINE)
            self.assertEqual(target.counters("p4py_traffic", 2), [0, 2])

    def test_16_ipv6_tcp_checksum_and_hop_limit(self):
        from switch import Switch
        from test_ipv6_edits import SOURCE, cases

        source = self.root / "ip6.py"
        source.write_text(SOURCE)
        output = self.root / "ip6"
        build(source, output, verify=True)
        with Switch(output) as target:
            for label, data, port, expected in cases():
                with self.subTest(case=label):
                    target.expect(data, port, expected)

    def test_17_target_identifiers(self):
        from switch import Switch
        from test_custom import CUSTOM, DATA, OUTPUT
        from test_release_contract import COLLISIONS

        from p4py import table_commands

        source, output = self.root / "names.py", self.root / "names"
        source.write_text(COLLISIONS)
        rows = {
            "fib": {"02:00:00:00:00:01": {"next_port": 1}},
            "fib_next": {"02:00:00:00:00:02": {"port": 2}},
        }
        build(source, output, entries=rows, verify=True)
        with Switch(output) as target:
            for command in table_commands(output):
                self.assertIn("Entry has been added", target.command(command))
            target.expect(BASELINE, 1, BASELINE)
            self.assertEqual(target.counters("p4py_fib_hit", 1), [1])
        source.write_text(CUSTOM.replace("Trace", "Control").replace("trace", "control"))
        build(source, output, verify=True)
        with Switch(output) as target:
            target.expect(DATA, 2, OUTPUT)

    def test_18_fresh_vector_rows(self):
        from switch import Switch, check_pcap

        from p4py import table_commands

        for index, row in enumerate(VECTORS):
            with self.subTest(index=index, program=row["program"]):
                output = self.root / f"vector-{index}"
                build(
                    EXAMPLES / (row["program"] + ".py"), output, verify=True, entries=row["entries"]
                )
                data = bytes.fromhex(row["frame_hex"])
                goal = row["expected"]
                if len(data) < 14:
                    self.assertEqual(goal, {"decision": "drop", "port": None, "frame_hex": None})
                    self.assertEqual(row["ingress"], 0)
                    check_pcap(output, [BASELINE, data], {0: [], 1: [BASELINE], 2: []}, drops=[1])
                    continue
                expected = bytes.fromhex(goal["frame_hex"]) if goal["decision"] == "send" else None
                with Switch(output) as target:
                    for command in table_commands(output):
                        self.assertIn("Entry has been added", target.command(command))
                    target.expect(data, goal["port"], expected, ingress=row["ingress"])

    def test_19_documented_tutorial(self):
        from tutorial import exercise

        exercise(self, self.root, BASELINE)

    def test_20_ipv6_table_and_guarded_narrowing(self):
        from switch import Switch
        from test_release_contract import IPV6_TABLE, addresses

        from p4py import table_commands

        source, output = self.root / "ip6.py", self.root / "ip6"
        source.write_text(IPV6_TABLE)
        rows = {"peers": {"2001:db8::ff": 2}}
        report = build(source, output, verify=True, entries=rows)
        (table,) = report["resources"]
        self.assertEqual((table["key_bits"], table["action_bits"]), (128, 9))
        hit, miss, forbidden = addresses()
        with Switch(output) as target:
            for command in table_commands(output):
                self.assertIn("Entry has been added", target.command(command))
            target.expect(hit, 2, hit)
            target.expect(miss, None)
            target.expect(forbidden, None)
            target.command(f"table_modify {table['table']} {table['action']} 0 0")
            target.expect(hit, 0, hit)
            target.command(f"table_modify {table['table']} {table['action']} 0 511")
            target.expect(hit, None)

    def test_21_family_specific_transport_parsing(self):
        from switch import Switch
        from test_parse_paths import POLICY, mixed_cases

        source, output = self.root / "families.py", self.root / "families"
        source.write_text(POLICY)
        build(source, output, verify=True)
        with Switch(output) as target:
            for label, frame, port, expected in mixed_cases():
                with self.subTest(case=label):
                    target.expect(frame, port, expected)

    def test_22_dual_stack_tcp_checksum(self):
        from switch import Switch
        from test_parse_paths import DUAL, dual_cases

        source, output = self.root / "dual.py", self.root / "dual"
        source.write_text(DUAL)
        build(source, output, verify=True)
        with Switch(output) as target:
            for frame, expected in dual_cases():
                target.expect(frame, 1, expected)

    def test_23_table_driven_vlan_fields(self):
        from layer_cases import tagged
        from switch import Switch
        from test_custom import DATA, TAG_LOOKUP

        from p4py import table_commands

        source, output = self.root / "tags.py", self.root / "tags"
        source.write_text(TAG_LOOKUP)
        entries = {"tags": {"02:00:00:00:00:01": 100}}
        build(source, output, verify=True, entries=entries)
        with Switch(output) as target:
            target.expect(DATA, None)
            for command in table_commands(output):
                self.assertIn("Entry has been added", target.command(command))
            target.expect(DATA, 2, tagged(DATA, 0xB064))
            target.expect(tagged(DATA, 1), None)
            target.command("table_modify p4py_tags hit_p4py_tags 0 0")
            target.expect(DATA, 2, tagged(DATA, 0xB000))


def main():
    for tool in [*PINS, "simple_switch_CLI", "unshare", "ip"]:
        if not shutil.which(tool):
            raise SystemExit(f"Required tool missing: {tool}")
    for tool, pin in PINS.items():
        output = subprocess.check_output([tool, "--version"], text=True, stderr=subprocess.STDOUT)
        if pin not in output.split():
            raise SystemExit(f"Expected {tool} {pin}, got {output}")
        print(f"{tool} {pin}", flush=True)
    print("Python", platform.python_version(), flush=True)
    if os.environ.get("P4PY_ISOLATED") != "yes":
        os.execvpe(
            "unshare",
            ["unshare", "-Urn", sys.executable, __file__, *sys.argv[1:]],
            dict(os.environ, P4PY_ISOLATED="yes"),
        )
    if socket.if_nameindex() != [(1, "lo")]:
        raise SystemExit("Refusing to run outside a fresh network namespace")
    from switch import setup_ports

    setup_ports()
    if len(sys.argv) == 3 and sys.argv[1] == "--export":
        from replay import export

        export(Path(sys.argv[2]).absolute())
        return
    unittest.main(verbosity=2)


if __name__ == "__main__":
    main()
