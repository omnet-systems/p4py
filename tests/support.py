"""Source-level fixtures shared by compiler tests."""

import importlib.util
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def example(name):
    """Load a fresh example without construction through the main guard."""
    spec = importlib.util.spec_from_file_location(f"_example_{name}", EXAMPLES / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    return module


def cli(*args, stdin=""):
    return subprocess.run(
        [sys.executable, "-m", "p4py", *args],
        text=True,
        capture_output=True,
        input=stdin,
        timeout=30,
    )


class ProgramTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.path = self.root / "policy.py"
        self.out = self.root / "out"

    def source(self, body):
        self.path.write_text(textwrap.dedent(body).strip() + "\n", encoding="utf-8")
        return self.path

    def program(self, statements, *, prelude="", name="handle"):
        return self.source(
            f"from p4py import run, send, drop\n{prelude}\n"
            f"def {name}(frame):\n{textwrap.indent(textwrap.dedent(statements).strip(), '    ')}\n"
            f'if __name__ == "__main__":\n    run({name})\n'
        )

    def rejected(self, code, **kwargs):
        from p4py import Error, check

        with self.assertRaises(Error) as cm:
            check(self.path, **kwargs)
        self.assertEqual(cm.exception.code, code, str(cm.exception))
        return cm.exception
