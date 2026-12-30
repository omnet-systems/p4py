"""Protect edited files and validate all data before emitting switch commands."""

import hashlib
import json

from support import EXAMPLES, ProgramTest, cli

from p4py import Error, build

SWITCH = EXAMPLES / "ethernet_switch.py"
ENTRIES = {"ports": {"02:00:00:00:00:01": 2}}


class ArtifactTests(ProgramTest):
    def test_rebuilding_only_replaces_unmodified_artifacts(self):
        self.out.mkdir()
        report = build(SWITCH, self.out)
        files = {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in self.out.iterdir()
            if p.name != "report.json"
        }
        self.assertEqual(report["artifacts_sha256"], files)
        self.assertEqual(build(SWITCH, self.out), report)
        self.assertNotEqual(build(SWITCH, self.out, entries=ENTRIES), report)
        program = self.out / "program.p4"
        program.write_text("// saved hand edits\n")
        with self.assertRaises(Error) as err:
            build(SWITCH, self.out)
        self.assertEqual(err.exception.code, "E502")
        self.assertEqual(program.read_text(), "// saved hand edits\n")

    def test_directories_with_lookalike_names_are_preserved(self):
        self.out.mkdir()
        original = self.out / "program.p4"
        original.write_text("// user project")
        with self.assertRaises(Error) as err:
            build(SWITCH, self.out)
        self.assertEqual(err.exception.status, 2)
        self.assertEqual(original.read_text(), "// user project")

    def test_artifact_symlink_is_never_followed(self):
        build(SWITCH, self.out)
        external = self.root / "other"
        owned = self.out / "program.p4"
        owned.rename(external)
        owned.symlink_to(external)
        with self.assertRaises(Error):
            build(SWITCH, self.out)
        self.assertTrue(owned.is_symlink())
        self.assertTrue(external.is_file())

    def test_invalid_control_plane_data_fails_before_output(self):
        build(SWITCH, self.out, entries=ENTRIES)
        path = self.out / "entries.json"
        (row,) = json.loads(path.read_text())["entries"]
        for changes in (
            {"key": None},
            {"parameters": [511]},
            {"key": "0x123/4"},
            {"parameters": []},
            {"resource": "unknown"},
            {"key": "0x1\nquit"},
        ):
            with self.subTest(changes=changes):
                path.write_text(json.dumps({"version": 1, "entries": [row, row | changes]}))
                result = cli("table-commands", self.out)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(json.loads(result.stderr)["code"], "E502")

    def test_unknown_table_kind_and_schema_mismatch(self):
        build(SWITCH, self.out, entries=ENTRIES)
        path = self.out / "resources.json"
        data = json.loads(path.read_text())
        (table,) = data["resources"]
        for changes in (
            {"kind": "regex"},
            {"key_bits": 129},
            {"action": "p4py_other_hit"},
            {"table": "p4py_other"},
            {"action_bits": 8},
            {"capacity": 0},
        ):
            with self.subTest(changes=changes):
                path.write_text(json.dumps(dict(data, resources=[table | changes])))
                result = cli("table-commands", self.out)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(json.loads(result.stderr)["code"], "E502")

    def test_duplicate_entries_and_reserved_port_keys(self):
        self.program(
            """
            choice = by_input.get(frame.ingress)
            if choice is None: return drop()
            return send(choice)
        """,
            prelude="from p4py import Map, Port\nby_input = Map[Port, Port](capacity=2)",
        )
        build(self.path, self.out, entries={"by_input": {"1": 2}})
        path = self.out / "entries.json"
        (row,) = json.loads(path.read_text())["entries"]
        for entries in ([row, row], [dict(row, key="0x1ff")]):
            path.write_text(json.dumps({"version": 1, "entries": entries}))
            result = cli("table-commands", self.out)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(json.loads(result.stderr)["code"], "E502")
