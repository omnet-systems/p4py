"""Release conformance of the command line with docs/diagnostics.md.

Backend cases use stub executables on an otherwise empty PATH, so results do
not depend on whether p4c is installed.
"""

import json
import os
import subprocess
import sys
import textwrap
from unittest.mock import patch

from support import ProgramTest, cli

FIELDS = {
    "version": int,
    "code": str,
    "severity": str,
    "file": str,
    "line": int,
    "column": int,
    "end_line": int,
    "end_column": int,
    "message": str,
    "hint": str,
}
MAPS = "from p4py import MAC, Map, Port\nports = Map[MAC, Port](capacity=16)\n"


class DiagnosticTest(ProgramTest):
    def diagnostic(self, result, code, status):
        """Require one JSON object on stderr, nothing on stdout, and return it."""
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertEqual(result.stdout, "")
        lines = result.stderr.splitlines()
        self.assertEqual(len(lines), 1, result.stderr)
        diag = json.loads(lines[0])
        for name, kind in FIELDS.items():
            self.assertIs(type(diag.get(name)), kind, name)
        self.assertEqual((diag["version"], diag["code"], diag["severity"]), (1, code, "error"))
        self.assertGreaterEqual(min(diag["line"], diag["column"]), 1)
        self.assertGreaterEqual(
            (diag["end_line"], diag["end_column"]), (diag["line"], diag["column"])
        )
        return diag

    def assertUnpublished(self):
        self.assertFalse(self.out.exists())
        self.assertEqual(list(self.root.glob(".p4py-*")), [])


class ProgramErrorTests(DiagnosticTest):
    def everywhere(self, code):
        """check, simulate and build must agree on an invalid program."""
        diag = self.diagnostic(cli("check", self.path), code, 1)
        self.assertEqual(self.diagnostic(cli("simulate", self.path, stdin="00\n"), code, 1), diag)
        self.assertEqual(self.diagnostic(cli("build", self.path, "-o", self.out), code, 1), diag)
        self.assertUnpublished()
        return diag

    def located(self, diag, text):
        """The span must select exactly this text in the user's file."""
        self.assertEqual((diag["file"], diag["line"]), ("policy.py", diag["end_line"]))
        line = self.path.read_text(encoding="utf-8").splitlines()[diag["line"] - 1]
        self.assertEqual(line[diag["column"] - 1 : diag["end_column"] - 1], text)

    def test_e001_missing_and_duplicate_registration(self):
        prefix = "from p4py import run, drop\ndef f(p): return drop()\n"
        self.source(prefix)
        self.everywhere("E001")
        self.source(prefix + 'if __name__ == "__main__":\n    run(f)\n    run(f)')
        self.assertIn(self.everywhere("E001")["line"], (4, 5))

    def test_e002_path_without_a_decision(self):
        self.program("if frame.ingress == 1:\n    return drop()")
        diag = self.everywhere("E002")
        self.assertEqual(diag["file"], "policy.py")
        self.assertTrue(diag["hint"])

    def test_e101_reports_the_call_chain(self):
        self.program(
            "return outer(frame)",
            prelude=textwrap.dedent("""
            def inner(packet):
                return print()
            def outer(packet):
                return inner(packet)
        """),
        )
        diag = self.everywhere("E101")
        self.located(diag, "print()")
        self.assertIn("handle -> outer -> inner", diag["message"])

    def test_e102_reports_expected_and_inferred_intervals(self):
        # The non-ASCII name checks that columns count characters, not bytes.
        self.program("é = 1; return send(frame.ingress + 500)")
        diag = self.everywhere("E102")
        self.assertEqual(diag["line"], 4)
        self.assertRegex(
            diag["message"], r"[Ee]xpected.*\b0\b.*\b510\b.*inferred.*\b500\b.*\b10\d\d\b"
        )
        line = self.path.read_text(encoding="utf-8").splitlines()[3]
        self.assertIn(
            line[diag["column"] - 1 : diag["end_column"] - 1],
            ("frame.ingress + 500", "send(frame.ingress + 500)"),
        )

    def test_e201_matches_the_documented_example(self):
        path = self.root / "router.py"
        path.write_text(
            textwrap.dedent("""\
            from p4py import drop, run


            def receive(packet):
                if packet.ingress == 1:
                    return drop()
                return packet.ipv4.ttl


            if __name__ == "__main__":
                run(receive)
        """),
            encoding="utf-8",
        )
        diag = self.diagnostic(cli("check", path), "E201", 1)
        self.assertEqual(
            [diag[k] for k in ("file", "line", "column", "end_line", "end_column")],
            ["router.py", 7, 12, 7, 27],
        )
        self.assertIn("IPv4 may be absent", diag["message"])
        self.assertEqual(diag["hint"], "Return early when packet.ipv4 is None.")

    def test_e201_unchecked_optional_lookup(self):
        self.program("return send(ports.get(frame.ethernet.dst))", prelude=MAPS)
        self.assertTrue(self.everywhere("E201")["hint"])

    def test_e301_unsupported_resource_request(self):
        self.program(
            """
            first = ports.get(frame.ethernet.dst)
            second = ports.get(frame.ethernet.src)
            return drop()
        """,
            prelude=MAPS,
        )
        self.located(self.everywhere("E301"), "ports.get(frame.ethernet.src)")


class BackendTests(DiagnosticTest):
    def setUp(self):
        super().setUp()
        self.program("return send(3)")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        environment = patch.dict(os.environ, PATH=str(self.bin))
        environment.start()
        self.addCleanup(environment.stop)

    def stub(self, body, *, version="print('stub 1.0')"):
        tool = self.bin / "p4c-bm2-ss"
        script = (
            f"#!{sys.executable}\nimport sys\nfrom pathlib import Path\n"
            f"if '--version' in sys.argv:\n    {version}\n    sys.exit()\n"
            "lines = Path('program.p4').read_text().splitlines()\n"
        )
        tool.write_text(script + textwrap.dedent(body), encoding="utf-8")
        tool.chmod(0o755)

    def rejecting(self, text):
        """Reject the first generated line that contains text."""
        self.stub(f"""
            line = next(i for i, s in enumerate(lines, 1) if {text!r} in s)
            sys.exit(f"program.p4({{line}}): [--Werror=type] error: synthetic rejection")
        """)

    def verify(self):
        return cli("build", self.path, "-o", self.out, "--verify")

    def test_e401_mapped_rejection_points_to_python(self):
        self.rejecting("egress_spec = 3")
        diag = self.diagnostic(self.verify(), "E401", 1)
        self.assertEqual((diag["file"], diag["line"]), ("policy.py", 4))
        self.assertIn("[--Werror=type] error: synthetic rejection", diag["related"])
        self.assertUnpublished()

    def test_e401_unmapped_rejection_names_the_symbol_and_stage(self):
        self.assertEqual(cli("build", self.path, "-o", self.root / "plain").returncode, 0)
        lines = (self.root / "plain" / "program.p4").read_text().splitlines()
        line = next(i for i, s in enumerate(lines, 1) if s.startswith("control Update("))
        self.rejecting("control Update(")
        diag = self.diagnostic(self.verify(), "E401", 1)
        with self.subTest("generated location"):
            self.assertEqual((diag["file"], diag["line"]), ("program.p4", line))
        self.assertIn("synthetic rejection", diag["related"])
        self.assertUnpublished()
        summary = f"{diag['message']} {diag['hint']}"
        self.assertIn("p4c-bm2-ss", summary)
        with self.subTest("generated symbol"):
            self.assertRegex(summary, r"\bUpdate\b")

    def test_e401_rejection_without_a_location_does_not_guess(self):
        self.stub("print('error: midend failure', file=sys.stderr)\nsys.exit(4)\n")
        diag = self.diagnostic(self.verify(), "E401", 1)
        self.assertEqual(diag["file"], "program.p4")
        self.assertIn("p4c-bm2-ss", diag["message"])
        self.assertEqual(diag["related"], "error: midend failure")
        self.assertUnpublished()

    def test_e501_missing_or_unusable_tool(self):
        diag = self.diagnostic(self.verify(), "E501", 2)
        self.assertTrue(diag["hint"])
        self.assertUnpublished()
        self.stub("", version="sys.exit(3)")
        self.diagnostic(self.verify(), "E501", 2)
        self.assertUnpublished()

    def test_invalid_source_is_not_reported_as_a_missing_tool(self):
        self.program("return send(511)")
        self.diagnostic(self.verify(), "E102", 1)
        self.assertUnpublished()

    def test_successful_verification_keeps_tool_logs_off_stdout(self):
        self.stub("""
            print("synthetic warning", file=sys.stderr)
            print("synthetic progress")
            import json
            Path("program.json").write_text(json.dumps({
                "parsers": [{"name": "parser"}],
                "pipelines": [{"name": "ingress"}, {"name": "egress"}],
                "deparsers": [{"name": "deparser"}],
            }))
        """)
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["verified"])
        self.assertIn("synthetic warning", result.stderr)

    def test_broken_tool_output_never_marks_an_artifact_verified(self):
        for data in ("", "not JSON", "[]", "{}", '{"pipelines": []}'):
            with self.subTest(data=data):
                self.stub(f"Path('program.json').write_text({data!r})")
                self.diagnostic(self.verify(), "E501", 2)
                self.assertUnpublished()

    def test_empty_tool_version_is_a_dependency_failure(self):
        self.stub("Path('program.json').write_text('{}')", version="pass")
        self.diagnostic(self.verify(), "E501", 2)
        self.assertUnpublished()


class InvocationTests(DiagnosticTest):
    def setUp(self):
        super().setUp()
        self.program("return send(3)")

    def invocation(self, result):
        """Invocation failures exit 2 with a diagnostic that is not a program error."""
        self.assertEqual(result.returncode, 2, result.stderr)
        return self.diagnostic(result, "E502", 2)

    def test_cli_reports_the_installation_version(self):
        from importlib.metadata import PackageNotFoundError, version

        try:
            installed = version("p4py")
        except PackageNotFoundError:
            installed = "source checkout"
        result = cli("--version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"p4py {installed}")
        self.assertEqual(result.stderr, "")

    def test_command_line_errors(self):
        for args in (
            [],
            ["unknown"],
            ["check"],
            ["check", "--unknown", self.path],
            ["build", self.path],
            ["simulate", self.path, "--ingress", "one"],
        ):
            with self.subTest(args=args[:1] + args[2:]):
                result = cli(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("usage:", result.stderr)

    def test_missing_inputs(self):
        missing = self.root / "missing.py"
        for args in (
            ["check", missing],
            ["check", "--syntax-only", missing],
            ["check", self.root],
            ["simulate", missing],
            ["build", missing, "-o", self.out],
            ["table-commands", self.root / "missing"],
        ):
            with self.subTest(command=args[0]):
                self.invocation(cli(*args))
        self.assertUnpublished()

    def test_unusable_output_path_is_preserved(self):
        self.out.write_text("user", encoding="utf-8")
        for output in (self.out, self.out / "child"):
            with self.subTest(output=output.name):
                self.invocation(cli("build", self.path, "-o", output))
        self.assertEqual(self.out.read_text(encoding="utf-8"), "user")

    def test_unreadable_entries(self):
        entries = self.root / "entries.json"
        for label, data in [
            ("missing", None),
            ("syntax", b"["),
            ("type", b"[]"),
            ("encoding", b"\xff"),
            ("nesting", b"[" * 100_000),
        ]:
            if data is not None:
                entries.write_bytes(data)
            for command in (["simulate", self.path], ["build", self.path, "-o", self.out]):
                with self.subTest(entries=label, command=command[0]):
                    self.invocation(cli(*command, "--entries", entries))
        self.assertUnpublished()

    def test_ingress_outside_the_port_range(self):
        for value in ("-1", "511"):
            with self.subTest(ingress=value):
                self.invocation(cli("simulate", self.path, f"--ingress={value}", stdin="00\n"))

    def test_invalid_frame_keeps_earlier_results(self):
        frame = "00" * 14
        result = cli("simulate", self.path, stdin=f"{frame}\nxyz\n")
        self.assertEqual(
            json.loads(result.stdout), {"decision": "send", "port": 3, "frame_hex": frame}
        )
        result.stdout = ""
        diag = self.invocation(result)
        self.assertEqual(
            [diag[k] for k in ("file", "line", "column", "end_column")], ["<stdin>", 2, 1, 4]
        )

    def test_undecodable_frame_is_invalid_input(self):
        # Strict decoding is the interpreter's default in most UTF-8 locales.
        result = subprocess.run(
            [sys.executable, "-m", "p4py", "simulate", self.path],
            input=b"\xff\n",
            capture_output=True,
            timeout=30,
            env={**os.environ, "PYTHONIOENCODING": "utf-8:strict"},
        )
        result.stdout, result.stderr = result.stdout.decode(), result.stderr.decode()
        self.invocation(result)

    def test_lost_worker_is_an_internal_error(self):
        self.program("return drop()", prelude="import os\nos._exit(5)")
        for args in (["check", self.path], ["build", self.path, "-o", self.out]):
            with self.subTest(command=args[0]):
                result = cli(*args)
                self.assertEqual(result.returncode, 3, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr)
        self.assertUnpublished()
