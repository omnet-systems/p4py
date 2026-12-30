"""Run the tutorial's published shell commands using the installed console entry point."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from support import ROOT
from switch import Switch

from p4py import table_commands


def exercise(test, root, baseline):
    doc = (ROOT / "docs/tutorial.md").read_text(encoding="utf-8")
    policy, broken = re.findall(r"^```python\n(.*?)^```", doc, re.DOTALL | re.MULTILINE)
    commands = re.findall(r"^```sh\n(.*?)^```", doc, re.DOTALL | re.MULTILINE)
    test.assertEqual(len(commands), 7)
    source = root / "switch.py"
    source.write_text(policy)
    env = dict(os.environ, PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])

    def run(index, status=0):
        result = subprocess.run(
            ["/bin/sh", "-eu"],
            input=commands[index],
            text=True,
            cwd=root,
            env=env,
            capture_output=True,
            timeout=90,
        )
        test.assertEqual(result.returncode, status, commands[index] + "\n" + result.stderr)
        if status:
            test.assertEqual(result.stdout, "")
            return json.loads(result.stderr)
        return result.stdout.splitlines()

    def outcomes(index, ports):
        actual = [json.loads(line) for line in run(index)]
        expected = [
            {"decision": "send", "port": port, "frame_hex": data.hex()}
            if port is not None
            else {"decision": "drop", "port": None, "frame_hex": None}
            for data, port in zip(frames, ports, strict=True)
        ]
        test.assertEqual(actual, expected)

    frames = [baseline, baseline[:5] + b"\x03" + baseline[6:]]
    syntax, checked = map(json.loads, run(0))
    test.assertTrue(syntax["syntax_only"])
    test.assertFalse(checked["verified"])
    outcomes(1, [None, None])
    outcomes(2, [2, None])
    plain, command = run(3)
    test.assertFalse(json.loads(plain)["verified"])
    test.assertEqual(command, "table_add p4py_ports hit_p4py_ports 0x020000000001 => 2")
    test.assertEqual((root / "strict.py").read_text(), policy)
    source.write_text(policy.replace("return drop()", "return send(1)"))
    outcomes(4, [2, 1])
    verified = [json.loads(line)["verified"] for line in run(5)]
    test.assertEqual(verified, [True, True])
    for name, fallback in (("strict", None), ("fallback", 1)):
        pipeline = root / "build" / name
        with Switch(pipeline) as target:
            for line in table_commands(pipeline):
                test.assertIn("Entry has been added", target.command(line))
            target.expect(frames[0], 2, frames[0])
            target.expect(frames[1], fallback, None if fallback is None else frames[1])
    (root / "bad.py").write_text(broken)
    error = run(6, 1)
    test.assertEqual((error["code"], error["file"], error["line"]), ("E201", "bad.py", 5))
