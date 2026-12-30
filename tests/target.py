"""Required BMv2 tests, separate from the tool-free suite. Run from the repo root."""
import json
import os
from pathlib import Path
import platform
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

from p4py import build
from support import EXAMPLES, ROOT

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
        self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()},
                         {p.name: p.read_bytes() for p in repeat.iterdir()})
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
        check_pcap(self.pipeline("forwarding"), [BASELINE, short, BASELINE[:14]],
                   {0: [], 1: [BASELINE, BASELINE[:14]], 2: []}, drops=[1])

    def test_03_same_pipeline_miss_hit_and_zero(self):
        from switch import Switch
        from p4py import table_commands

        output = self.pipeline("ethernet_switch")
        schema = json.loads((output / "resources.json").read_text())["resources"][0]
        native = json.loads((output / "program.json").read_text())
        table = next(t for p in native["pipelines"] for t in p["tables"] if t["name"] == schema["table"])
        self.assertEqual(table["match_type"], "exact")
        self.assertEqual(table["max_size"], 4096)
        action = next(a for a in native["actions"] if a["name"] == schema["action"])
        self.assertEqual([param["bitwidth"] for param in action["runtime_data"]], [9])
        populated = self.root / "initial"
        build(EXAMPLES / "ethernet_switch.py", populated, entries=VECTORS[3]["entries"])
        self.assertEqual((output / "program.p4").read_bytes(), (populated / "program.p4").read_bytes())
        with Switch(output) as target:
            target.expect(BASELINE, None)
            command, = table_commands(populated)
            response = target.command(command)
            self.assertIn("Entry has been added", response)
            self.assertIn("020000000001", target.command(f"table_dump {schema['table']}"))
            target.expect(BASELINE, 2, BASELINE)
            target.expect(BASELINE[:5] + b"\x33" + BASELINE[6:], None)
            target.command(f"table_modify {schema['table']} {schema['action']} 0 0")
            target.expect(BASELINE, 0, BASELINE)

    def test_04_router(self):
        from switch import Switch
        from p4py import table_commands
        from router_vectors import ROUTES, router_cases, ipv4_frame

        output = self.pipeline("ipv4_router")
        rows = self.root / "router-initial"
        build(EXAMPLES / "ipv4_router.py", rows, entries=ROUTES)
        tables = json.loads((output / "resources.json").read_text())["resources"]
        table, = tables
        native = json.loads((output / "program.json").read_text())
        actual = next(t for p in native["pipelines"] for t in p["tables"] if t["name"] == table["table"])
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
        from switch import Switch
        from router_vectors import ipv4_frame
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
                target.expect(ipv4_frame(ttl=ttl), 2 if ttl == 254 else 1, ipv4_frame(ttl=ttl+1))
            target.expect(ipv4_frame(ttl=255), None)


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
        os.execvpe("unshare", ["unshare", "-Urn", sys.executable, __file__, *sys.argv[1:]],
                   dict(os.environ, P4PY_ISOLATED="yes"))
    if socket.if_nameindex() != [(1, "lo")]:
        raise SystemExit("Refusing to run outside a fresh network namespace")
    from switch import setup_ports
    setup_ports()
    unittest.main(verbosity=2)


if __name__ == "__main__":
    main()
