"""M2 lookup, presence, stable schema and control-plane contracts."""

import json

from support import EXAMPLES, ProgramTest, cli

from p4py import Error, build, check

SWITCH = EXAMPLES / "ethernet_switch.py"
PRELUDE = """from p4py import Map, MAC, Port
ports = Map[MAC, Port](capacity=4)
"""
LOOKUP = """
p = ports.get(frame.ethernet.dst)
if p is None:
    return drop()
return send(p)
"""


class LookupTests(ProgramTest):
    def test_switch_schema_and_separate_population(self):
        first, second = self.root / "empty", self.out
        build(SWITCH, first)
        entries = {"ports": {"02:00:00:00:00:01": 2}}
        report = build(SWITCH, second, entries=entries)
        resources = json.loads((second / "resources.json").read_text())["resources"]
        self.assertEqual(len(resources), 1)
        table = resources[0]
        self.assertEqual(table["id"], "ports")
        self.assertEqual((table["kind"], table["capacity"]), ("exact", 4096))
        self.assertEqual((table["key_bits"], table["action_bits"]), (48, 9))
        self.assertEqual(table["parameters"], [{"name": "value", "type": "Port", "bits": 9}])
        self.assertEqual(report["resources"], resources)
        self.assertEqual(len(report["configuration_sha256"]), 64)
        self.assertNotIn("02:00:00", json.dumps(report))
        for name in ("program.p4", "resources.json", "source-map.json"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
        self.assertEqual(json.loads((first / "entries.json").read_text())["entries"], [])
        encoded = json.loads((second / "entries.json").read_text())["entries"]
        self.assertEqual(
            encoded, [{"resource": "ports", "key": "0x020000000001", "parameters": [2]}]
        )
        result = cli("table-commands", second)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            f"table_add {table['table']} {table['action']} 0x020000000001 => 2",
        )

    def test_alias_and_distinct_resource_bindings(self):
        self.program(
            """
            first = alias.get(frame.ethernet.dst)
            copy = first
            if copy is not None:
                return send(first)
            second = backup.get(frame.ethernet.src)
            if second is None:
                return drop()
            return send(second)
        """,
            prelude=PRELUDE + "alias = ports\nbackup = Map[MAC, Port](capacity=3)",
        )
        report = check(self.path)
        self.assertEqual(
            {r["id"]: r["capacity"] for r in report["resources"]}, {"ports": 4, "backup": 3}
        )

    def test_construction_data_has_stable_order_and_overrides(self):
        self.program(
            LOOKUP,
            prelude=PRELUDE
            + """
ports[MAC("02:00:00:00:00:02")] = 2
ports[MAC("02:00:00:00:00:01")] = 3
""",
        )
        build(self.path, self.out, entries={"ports": {"02:00:00:00:00:02": 0}})
        rows = json.loads((self.out / "entries.json").read_text())["entries"]
        self.assertEqual([r["parameters"] for r in rows], [[3], [0]])

    def test_missing_check_or_wrong_key_or_callback_write(self):
        for body, code in [
            ("return send(ports.get(frame.ethernet.dst))", "E201"),
            (
                "p = ports.get(frame.ethernet.dst)\nif p is None: return send(p)\nreturn drop()",
                "E201",
            ),
            ("p = ports.get(frame.ethernet.ethertype)\nreturn drop()", "E102"),
            ("ports[frame.ethernet.src] = 2\nreturn drop()", "E101"),
        ]:
            with self.subTest(body=body):
                self.program(body, prelude=PRELUDE)
                err = self.rejected(code)
                self.assertIn("handle", str(err))

    def test_cli_rejects_invalid_entries_before_writing(self):
        for entries in (
            {"other": {}},
            {"ports": {"invalid": 1}},
            {"ports": {"02:00:00:00:00:01": 511}},
            {"ports": []},
        ):
            with self.subTest(entries=entries):
                with self.assertRaises(Error):
                    build(SWITCH, self.out, entries=entries)
                self.assertFalse(self.out.exists())

    def test_unsupportable_capacity_reports_target_error(self):
        self.program(LOOKUP, prelude=PRELUDE.replace("capacity=4", "capacity=2**35"))
        self.rejected("E301")
