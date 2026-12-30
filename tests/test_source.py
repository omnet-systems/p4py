import ast
import functools
import tempfile
import textwrap
import unittest
from pathlib import Path

from p4py.diagnostics import Error, Span
from p4py.source import check_registration, resolve

ROOT = Path(__file__).resolve().parents[1]
GUARD = 'if __name__ == "__main__":\n'


class SourceCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "program.py"

    def write(self, text):
        data = text if isinstance(text, bytes) else textwrap.dedent(text).encode()
        self.path.write_bytes(data)
        return self.path

    def load(self, text, **names):
        """Execute a program file and return its namespace."""
        path = self.write(text)
        env = {"__name__": "program", **names}
        exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), env)
        return env

    def fails(self, code, call, *args):
        with self.assertRaises(Error) as caught:
            call(*args)
        error = caught.exception
        self.assertEqual(error.code, code)
        self.assertIsInstance(error.span, Span)
        self.assertNotIn(str(self.path.parent), str(error))
        self.assertNotIn("/", error.span.file)
        return error


class ResolveTests(SourceCase):
    def test_function_and_globals(self):
        marker = object()
        env = self.load("\n\nPORT = 3\ndef choose(frame):\n    return marker\n", marker=marker)
        source = resolve(env["choose"])
        self.assertIsInstance(source.node, ast.FunctionDef)
        self.assertEqual((source.node.name, source.node.lineno), ("choose", 4))
        self.assertIs(source.env["marker"], marker)
        self.assertIs(source.env["len"], len)
        self.assertEqual(source.env["PORT"], 3)
        self.assertIsNone(source.receiver)
        self.assertEqual(source.file, "program.py")

    def test_closure_overrides_global(self):
        value = object()
        env = self.load("""
            limit = 1
            def make(limit):
                def inner(p):
                    return limit
                return inner
        """)
        source = resolve(env["make"](value))
        self.assertIs(source.env["limit"], value)
        self.assertEqual(source.node.name, "inner")

    def test_unbound_closure_never_falls_back_to_global(self):
        env = self.load("""
            limit = 1
            def make():
                def inner(p):
                    return limit
                return inner
                limit = 2
        """)
        self.fails("E101", resolve, env["make"]())

    def test_bound_method(self):
        env = self.load("""
            class A:
                def go(self, p):
                    return p
            class B:
                def go(self, p):
                    return 2
        """)
        receiver = env["B"]()
        source = resolve(receiver.go)
        self.assertIs(source.receiver, receiver)
        self.assertEqual(source.node.lineno, 6)
        self.assertIsNone(resolve(env["A"].go).receiver)

    def test_same_name_uses_live_definition(self):
        env = self.load("""
            def f(p):
                return 1
            first = f
            def f(p):
                return 2
        """)
        self.assertEqual(resolve(env["first"]).node.lineno, 2)
        self.assertEqual(resolve(env["f"]).node.lineno, 5)

    def test_unicode_span(self):
        env = self.load('def f(p):\n    return "é😀", p\n')
        source = resolve(env["f"])
        value = source.node.body[0].value
        self.assertEqual(source.span(value.elts[0]), Span("program.py", 2, 12, 2, 16))
        self.assertEqual(source.span(value.elts[1]), Span("program.py", 2, 18, 2, 19))
        self.assertEqual(source.span(source.node.args), source.span(source.node))

    def test_encodings_and_newlines(self):
        for data in (
            '# coding: latin-1\r\ndef f(p):\r\n    return "é", p\r\n'.encode("latin-1"),
            b"\xef\xbb\xbf" + '#\ndef f(p):\n    return "é", p\n'.encode(),
            '#\x0c\u2028\ndef f(p):\n    return "é", p\n'.encode(),
        ):
            with self.subTest(data=data):
                source = resolve(self.load(data)["f"])
                node = source.node.body[0].value.elts[1]
                self.assertEqual(source.span(node), Span("program.py", 3, 17, 3, 18))

    def test_rejects_unsupported_definitions(self):
        cases = {
            "generator": "def f(p):\n    yield p\n",
            "async": "async def f(p):\n    return p\n",
            "async generator": "async def f(p):\n    yield p\n",
            "lambda": "f = lambda p: p\n",
            "decorator": "def same(x): return x\n@same\ndef f(p):\n    return p\n",
            "varargs": "def f(*p):\n    return p\n",
            "kwargs": "def f(**p):\n    return p\n",
            "keyword only": "def f(*, p):\n    return p\n",
            "positional only": "def f(p, /):\n    return p\n",
            "default": "def f(p=1):\n    return p\n",
            "live default": "def f(p):\n    return p\nf.__defaults__ = (1,)\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.fails("E101", resolve, self.load(text)["f"])

    def test_rejects_wraps(self):
        env = self.load(
            """
            def wrap(fn):
                @wraps(fn)
                def inner(p):
                    return fn(p)
                return inner
            def g(p):
                return p
            def plain(p):
                return p
            plain.__wrapped__ = g
        """,
            wraps=functools.wraps,
        )
        self.fails("E101", resolve, env["wrap"](env["g"]))
        self.fails("E101", resolve, env["plain"])

    def test_rejects_non_functions(self):
        class Callable:
            def __call__(self, p):
                return p

        for value in (len, int, Callable(), functools.partial(resolve), None):
            with self.subTest(value=type(value)):
                self.fails("E101", resolve, value)

    def test_rejects_dynamic_missing_and_stale_source(self):
        env = {}
        exec("def f(p):\n    return p\n", env)
        self.fails("E101", resolve, env["f"])

        fn = self.load("def f(p):\n    return 1\n")["f"]
        self.write("def f(p):\n    return 2\n")
        self.fails("E101", resolve, fn)
        self.write("def f(p:\n")
        self.fails("E101", resolve, fn)
        self.path.unlink()
        self.fails("E101", resolve, fn)

    def test_method_without_receiver_parameter(self):
        env = self.load("class A:\n    def go():\n        return 1\n")
        self.fails("E101", resolve, env["A"]().go)


class RegistrationTests(SourceCase):
    def check(self, text):
        return check_registration(self.write(text))

    def rejects(self, text, code="E001"):
        return self.fails(code, check_registration, self.write(text))

    def test_examples(self):
        for path in sorted((ROOT / "examples").glob("*.py")):
            with self.subTest(path.name):
                span = check_registration(path)
                self.assertEqual((span.file, span.column), (path.name, 5))

    def test_import_forms(self):
        for imports, call in (
            ("from p4py import run", "run"),
            ("from p4py import run as go", "go"),
            ("from p4py import *", "run"),
            ("import p4py", "p4py.run"),
            ("import p4py as p", "p.run"),
            ("import p4py, p4py.packets", "p4py.run"),
        ):
            with self.subTest(imports):
                span = self.check(f"{imports}\ndef cb(p): pass\n{GUARD}    {call}(cb)\n")
                self.assertEqual(span, Span("program.py", 4, 5, 4, 9 + len(call)))

    def test_does_not_execute(self):
        self.check(f"from p4py import run\nraise SystemExit\n{GUARD}    run(cb)\n")

    def test_imported_callback_and_unrelated_run(self):
        self.check(f"""
from subprocess import run as spawn
import subprocess
from helpers import receive
from p4py import run
def helper(run):
    return run(1), subprocess.run([]), spawn([])
class Job:
    def run(self): return self.run()
values = [run for run in (1, 2)]
{GUARD}    run(receive)
""")

    def test_rejects_registration_shapes(self):
        head = "from p4py import run\ndef cb(p): pass\n"
        cases = {
            "empty": "",
            "missing": head,
            "unguarded": head + "run(cb)\n",
            "duplicate in guard": head + GUARD + "    run(cb)\n    run(cb)\n",
            "duplicate guards": head + (GUARD + "    run(cb)\n") * 2,
            "earlier call": head + "run(cb)\n" + GUARD + "    run(cb)\n",
            "call in function": head + "def f(): run(cb)\n" + GUARD + "    run(cb)\n",
            "call in callee import": head
            + "def f():\n    from p4py import run as r\n    r(cb)\n"
            + GUARD
            + "    run(cb)\n",
            "alias": head + "go = run\n" + GUARD + "    run(cb)\n",
            "nested in guard": head + GUARD + "    if True:\n        run(cb)\n",
            "nested call": head + GUARD + "    print(run(cb))\n",
            "not final": head + GUARD + "    run(cb)\nx = 1\n",
            "else": head + GUARD + "    run(cb)\nelse:\n    pass\n",
            "wrong guard": head + 'if __name__ != "__main__":\n    run(cb)\n',
            "rebound guard": head + '__name__ = "x"\n' + GUARD + "    run(cb)\n",
            "no argument": head + GUARD + "    run()\n",
            "two arguments": head + GUARD + "    run(cb, cb)\n",
            "keyword": head + GUARD + "    run(fn=cb)\n",
            "called callback": head + GUARD + "    run(cb())\n",
            "lambda": head + GUARD + "    run(lambda p: p)\n",
            "starred": head + GUARD + "    run(*cb)\n",
            "async": "from p4py import run\nasync def cb(p): pass\n" + GUARD + "    run(cb)\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.rejects(text)

    def test_rejects_shadowed_run(self):
        for setup in (
            "from subprocess import run",
            "from p4py import run\nfrom subprocess import run",
            "from p4py import run\ndef run(p): pass",
            "from p4py import run\nrun = print",
            "from p4py import run\nfor run in (): pass",
            "from p4py import run\ndef f():\n    global run\n    run = 1",
            "from p4py import run\n[(run := x) for x in ()]",
            "",
        ):
            with self.subTest(setup):
                self.rejects(f"{setup}\n{GUARD}    run(cb)\n")
        self.rejects(f"import p4py\np4py = print\n{GUARD}    p4py.run(cb)\n")
        self.rejects(f"import p4py\np4py.run = print\n{GUARD}    p4py.run(cb)\n")

    def test_duplicate_span(self):
        error = self.rejects(f"from p4py import run\ndef é(p): pass\nrun(é)\n{GUARD}    run(é)\n")
        self.assertEqual((error.span.line, error.span.column), (3, 1))

    def test_bad_source(self):
        error = self.rejects("x = 1\nif :\n", "E101")
        self.assertEqual((error.span.file, error.span.line), ("program.py", 2))
        for data in (b"# coding: nonsense\n", b'x = "\xff"\n', b"x = 1\0\n", b"return 1\n"):
            with self.subTest(data=data):
                self.rejects(data, "E101")
        self.path.unlink()
        self.fails("E101", check_registration, self.path)


if __name__ == "__main__":
    unittest.main()
