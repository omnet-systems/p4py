"""M1 contracts for the Python interface, validation, builds and CLI."""

import json
import os
from contextlib import redirect_stderr
from dataclasses import FrozenInstanceError
from io import StringIO
from unittest import TestCase
from unittest.mock import patch

from support import EXAMPLES, ProgramTest, cli


class RuntimeTests(TestCase):
    def test_decision_is_immutable_and_port_zero_is_valid(self):
        from p4py import Decision, drop, send

        self.assertIsInstance(send(0), Decision)
        self.assertEqual(send(0).port, 0)
        self.assertIsNone(drop().port)
        with self.assertRaises(FrozenInstanceError):
            send(1).port = 2

    def test_ports_exclude_reserved_value_and_booleans(self):
        from p4py import Port, send

        self.assertEqual(int(Port(510)), 510)
        for value in (True, -1, 511, 512, 3.5, "1", None):
            with self.subTest(value=value), self.assertRaises((ValueError, TypeError)):
                send(value)

    def test_session_uses_ingress_and_preserves_bytes(self):
        from p4py import Frame, Session, drop, send

        def by_port(packet):
            if packet.ingress == 2:
                return drop()
            return send(0)

        session = Session(by_port)
        data = bytes(range(60))
        self.assertEqual(
            session.process(Frame(data, ingress=2)).to_dict(),
            {"decision": "drop", "port": None, "frame_hex": None},
        )
        self.assertEqual(
            session.process(data).to_dict(),
            {"decision": "send", "port": 0, "frame_hex": data.hex()},
        )
        with self.assertRaises((ValueError, TypeError)):
            session.process("abc")


class ValidationTests(ProgramTest):
    def test_one_final_guarded_registration(self):
        prefix = "from p4py import run, drop\ndef f(p): return drop()\n"
        for tail in (
            "",
            "run(f)",
            "def setup(): run(f)\nsetup()",
            'if __name__ == "__main__":\n    run(f)\n    run(f)',
            'if __name__ == "__main__": run(f)\nx = 2',
            'async def g(p): return drop()\nif __name__ == "__main__": run(g)',
        ):
            with self.subTest(tail=tail):
                self.source(prefix + tail)
                self.rejected("E001")

    def test_callback_must_return_decision_on_every_path(self):
        for statement in ("pass", "return", "return 4", "if frame.ingress == 1: return drop()"):
            with self.subTest(statement=statement):
                self.program(statement)
                self.rejected("E002")

    def test_unsupported_and_unsafe_dormant_branch(self):
        for expr, code in [
            ("eval('2')", "E101"),
            ("send(511)", "E102"),
            ("send(True)", "E102"),
            ("send(-1)", "E102"),
            ("send(1.0)", "E101"),
        ]:
            with self.subTest(expr=expr):
                self.program(f"if frame.ingress == 5:\n    return {expr}\nreturn drop()")
                err = self.rejected(code)
                self.assertEqual((err.span.file, err.span.line), ("policy.py", 5))
                self.assertGreater(err.span.end_column, err.span.column)
                if expr == "send(511)":
                    self.assertIn("510", str(err))
                    self.assertIn("511", str(err))

    def test_syntax_mode_does_not_import_or_execute(self):
        marker = self.root / "created"
        self.program("return send(4)", prelude=f'open({str(marker)!r}, "w").close()')
        proc = cli("check", "--syntax-only", self.path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(marker.exists())
        self.source("def whoops(:")
        proc = cli("check", "--syntax-only", self.path)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stderr)["line"], 1)

    def test_capture_is_fresh_once_per_build_without_sample_calls(self):
        from p4py import build

        count = self.root / "runs"
        self.program(
            "return send(PORT)",
            prelude=f"""
from pathlib import Path
marker = Path({str(count)!r})
marker.write_text((marker.read_text() if marker.exists() else "") + "x")
print("construction log")
PORT = sum((2, 3))
""",
            name="route_this",
        )
        with redirect_stderr(StringIO()) as log:
            build(self.path, self.out)
        self.assertIn("construction log", log.getvalue())
        self.assertEqual(count.read_text(), "x")
        self.assertIn("egress_spec = 5", (self.out / "program.p4").read_text())
        proc = cli("check", self.path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("construction log", proc.stderr)
        self.assertIsInstance(json.loads(proc.stdout), dict)
        self.assertEqual(count.read_text(), "xx")

    def test_dynamic_or_rebound_call_target_is_not_a_builtin(self):
        self.program("return send(3)", prelude="def send(n): return print(n)")
        error = self.rejected("E101")
        self.assertIn("handle", str(error))

    def test_json_diagnostic_on_stderr(self):
        self.program("return send(512)")
        result = cli("simulate", self.path, stdin="00\n")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "")
        diag = json.loads(result.stderr)
        self.assertEqual((diag["version"], diag["code"], diag["severity"]), (1, "E102", "error"))
        self.assertEqual((diag["file"], diag["line"]), ("policy.py", 4))


class BuildTests(ProgramTest):
    def test_two_independent_builds_and_source_map(self):
        from p4py import build

        files = {"program.p4", "resources.json", "entries.json", "source-map.json", "report.json"}
        one, two = self.root / "a", self.root / "b"
        self.program("return send(17)", name="egress_policy")
        for directory in (one, two):
            report = build(self.path, directory)
            self.assertFalse(report["verified"])
            self.assertEqual({f.name for f in directory.iterdir()}, files)
        for f in files:
            a = (one / f).read_bytes()
            self.assertEqual(a, (two / f).read_bytes(), f)
            self.assertNotIn(os.fsencode(self.root), a)
            if f.endswith(".json"):
                self.assertEqual(json.loads(a)["version"], 1)
        p4 = (one / "program.p4").read_text().splitlines()
        mappings = json.loads((one / "source-map.json").read_text())["mappings"]
        line = next(i for i, s in enumerate(p4, start=1) if "egress_spec = 17" in s)
        span = next(m["source"] for m in mappings if m["start"] <= line <= m["end"])
        self.assertEqual((span["file"], span["line"]), ("policy.py", 4))

    def test_drop_program_can_build_and_failed_pass_does_not_replace_output(self):
        from p4py import Error, build

        self.program("return drop()", name="discard")
        build(self.path, self.out)
        previous = (self.out / "program.p4").read_text()
        self.assertNotIn("egress_spec =", previous)
        self.program("return send(511)")
        with self.assertRaises(Error):
            build(self.path, self.out)
        self.assertEqual((self.out / "program.p4").read_text(), previous)

    def test_missing_tool_is_a_dependency_error_and_publishes_nothing(self):
        with patch.dict(os.environ, PATH=str(self.root)):
            result = cli("build", EXAMPLES / "forwarding.py", "-o", self.out, "--verify")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stderr)["code"], "E501")
        self.assertFalse(self.out.exists())

    def test_target_rejection_is_mapped_to_the_return(self):
        from p4py import Error, build

        self.program("return send(3)")
        tool = self.root / "p4c-bm2-ss"
        tool.write_text("""#!/bin/sh
if [ "$1" = "--version" ]; then echo "Version test"; exit 0; fi
line=$(grep -n 'egress_spec = 3' program.p4 | cut -d: -f1)
echo "program.p4($line): error: synthetic rejection" >&2
exit 1
""")
        tool.chmod(0o755)
        with patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}"):
            with self.assertRaises(Error) as caught:
                build(self.path, self.out, verify=True)
        error = caught.exception
        self.assertEqual(error.code, "E401")
        self.assertEqual((error.span.file, error.span.line), ("policy.py", 4))
        self.assertIn("synthetic rejection", error.related)
        self.assertFalse(self.out.exists())

    def test_output_directory_cannot_destroy_user_files(self):
        from p4py import Error, build

        self.program("return send(3)")
        self.out.mkdir()
        sentinel = self.out / "keep"
        sentinel.write_text("user")
        with self.assertRaises(Error):
            build(self.path, self.out)
        self.assertEqual(sentinel.read_text(), "user")
