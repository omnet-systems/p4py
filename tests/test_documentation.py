"""Verify published Python snippets and links without network access."""

import json
import os
import re
import subprocess
import sys

from support import ROOT, ProgramTest, cli
from test_custom import DATA, OUTPUT

from p4py import build


def blocks(name, language):
    text = (ROOT / name).read_text(encoding="utf-8")
    return re.findall(r"^```" + language + r"\n(.*?)^```", text, re.S | re.M)


class DocumentationTests(ProgramTest):
    def test_readme_links_and_forwarding_result(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        links = re.findall(r"\]\(https://github.com/omnet-systems/p4py/blob/main/([^)]+)\)", text)
        self.assertTrue(links)
        for path in links:
            self.assertTrue((ROOT / path).is_file(), path)
        (expected,) = blocks("README.md", "json")
        run = cli(
            "simulate", ROOT / "examples/forwarding.py", stdin="02000000000102000000000288b5\n"
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout), json.loads(expected))

    def test_session_example_uses_the_documented_switch(self):
        (program,) = blocks("README.md", "python")
        self.assertEqual(program, blocks("docs/tutorial.md", "python")[0])
        (self.root / "switch.py").write_text(program)
        example = self.root / "client.py"
        example.write_text(blocks("docs/standard-library.md", "python")[0])
        env = os.environ.copy()
        if env.get("PYTHONPATH"):
            env["PYTHONPATH"] = os.pathsep.join(
                os.path.abspath(p) for p in env["PYTHONPATH"].split(os.pathsep)
            )
        result = subprocess.run(
            [sys.executable, example],
            cwd=self.root,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_custom_header_example_and_router_entries(self):
        self.source(blocks("docs/standard-library.md", "python")[1])
        result = cli("simulate", self.path, stdin=DATA.hex() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout), {"decision": "send", "port": 2, "frame_hex": OUTPUT.hex()}
        )
        (routes,) = blocks("docs/standard-library.md", "json")
        build(ROOT / "examples/ipv4_router.py", self.out, entries=json.loads(routes))
        entries = json.loads((self.out / "entries.json").read_text())["entries"]
        self.assertEqual(entries[0]["key"], "0xc0000200/24")
        self.assertEqual(entries[0]["parameters"], [2, 0x020000000010, 0x020000000020])

    def test_ten_unchanged_sources_as_scripts_and_cli_programs(self):
        from replay import programs

        rows, config = programs()
        folder = ROOT / "examples"
        self.assertEqual({p.stem for p in folder.glob("*.py")}, set(rows))
        drop = {"decision": "drop", "port": None, "frame_hex": None}
        for name, tests in sorted(rows.items()):
            with self.subTest(example=name):
                program = folder / (name + ".py")
                inputs = "".join(frame.hex() + "\n" for _, frame, _, _ in tests)
                expected = [
                    drop
                    if port is None
                    else {"decision": "send", "port": port, "frame_hex": data.hex()}
                    for _, _, port, data in tests
                ]
                # The scripts start without control-plane entries.
                direct = subprocess.run(
                    [sys.executable, program],
                    text=True,
                    input=inputs,
                    capture_output=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(direct.returncode, 0, direct.stderr)
                self.assertEqual(direct.stderr, "")
                self.assertEqual(
                    [json.loads(line) for line in direct.stdout.splitlines()],
                    [drop] * len(tests) if config.get(name) else expected,
                )
                entries = self.root / "entries.json"
                entries.write_text(json.dumps(config.get(name, {})))
                populated = cli("simulate", program, "--entries", entries, stdin=inputs)
                self.assertEqual(populated.returncode, 0, populated.stderr)
                self.assertEqual(populated.stderr, "")
                self.assertEqual(
                    [json.loads(line) for line in populated.stdout.splitlines()], expected
                )
