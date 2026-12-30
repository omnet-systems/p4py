"""Locate callback source and check registration without executing it."""

from __future__ import annotations

import ast
import inspect
import io
import tokenize
import types
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import NoReturn

from .diagnostics import Error, Span

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_GUARD = ast.dump(ast.parse('__name__ == "__main__"', mode="eval").body)
_HINT = 'End the file with: if __name__ == "__main__": run(callback)'
_MISSING = object()


@dataclass(frozen=True)
class Binding:
    """A reachable construction value watched by the original Python callback."""

    name: str
    span: Span
    expected: object
    read: Callable[[], object]

    def check(self):
        try:
            value = self.read()
        except (AttributeError, ValueError):
            value = _MISSING
        if value is not self.expected:
            raise Error(
                "E101",
                f"{self.name} changed after registration",
                self.span,
                "Construct a new session after changing configuration.",
            )


@dataclass(frozen=True, eq=False)
class Source:
    node: ast.FunctionDef
    env: dict[str, object] = field(repr=False)
    receiver: object | None
    file: str
    lines: tuple[str, ...] = field(repr=False)
    local_names: frozenset[str] = field(repr=False)
    fn: types.FunctionType = field(repr=False)

    def binding(self, name: str, node: ast.AST) -> Binding:
        fn = self.fn
        if name in fn.__code__.co_freevars:
            cell = fn.__closure__[fn.__code__.co_freevars.index(name)]

            def read():
                return cell.cell_contents
        else:

            def read():
                return fn.__globals__.get(name, fn.__builtins__.get(name, _MISSING))

        return Binding(name, self.span(node), self.env[name], read)

    def span(self, node: ast.AST) -> Span:
        """Return the node's span, or the function's if the node has no position."""
        return _span(self.file, self.lines, node if hasattr(node, "lineno") else self.node)


@dataclass(frozen=True)
class _Parsed:
    file: str
    lines: tuple[str, ...]
    tree: ast.Module
    code: types.CodeType

    def span(self, node: ast.AST) -> Span:
        return _span(self.file, self.lines, node)


def _span(file: str, lines: tuple[str, ...], node: ast.AST) -> Span:
    def column(line: int, offset: int) -> int:
        # AST offsets count UTF-8 bytes.
        return len(lines[line - 1].encode()[:offset].decode(errors="ignore")) + 1

    return Span(
        file,
        node.lineno,
        column(node.lineno, node.col_offset),
        node.end_lineno,
        column(node.end_lineno, node.end_col_offset),
    )


def _parse(path: Path) -> _Parsed:
    file = path.name
    try:
        data = path.read_bytes()
    except (OSError, ValueError):
        raise Error("E101", "Source file is unavailable", Span(file)) from None
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        text = io.TextIOWrapper(io.BytesIO(data), encoding=encoding).read()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text, filename=file)
            # Compiling also finds errors that parsing alone accepts.
            code = compile(text, file, "exec", dont_inherit=True)
    except SyntaxError as error:
        line, column = max(error.lineno or 1, 1), max(error.offset or 1, 1)
        end_line, end_column = error.end_lineno or line, error.end_offset or 0
        if (end_line, end_column) <= (line, column):
            end_line, end_column = line, column + 1
        raise Error(
            "E101",
            f"Invalid Python source: {error.msg}",
            Span(file, line, column, end_line, end_column),
        ) from None
    except UnicodeError:
        raise Error("E101", "Source does not match its declared encoding", Span(file)) from None
    except (ValueError, RecursionError, MemoryError):
        raise Error("E101", "Source cannot be parsed", Span(file)) from None
    return _Parsed(file, tuple(text.split("\n")), tree, code)


def _contains(root: types.CodeType, wanted: types.CodeType) -> bool:
    pending = [root]
    while pending:
        code = pending.pop()
        if code == wanted:
            return True
        pending += [c for c in code.co_consts if isinstance(c, types.CodeType)]
    return False


def _private_names(tree: ast.Module, node: ast.FunctionDef) -> None:
    """Match the lexical class prefix used in the function's compiled names."""
    enclosing = [
        cls for cls in ast.walk(tree) if isinstance(cls, ast.ClassDef) and node in ast.walk(cls)
    ]
    if not enclosing or not (prefix := enclosing[-1].name.lstrip("_")):
        return

    def mangle(name):
        return "_" + prefix + name if name.startswith("__") and not name.endswith("__") else name

    # This tree is private to resolve(). Keep the original line/column offsets.
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            child.id = mangle(child.id)
        elif isinstance(child, ast.arg):
            child.arg = mangle(child.arg)


def resolve(fn: object) -> Source:
    """Find the definition and live environment of a function or bound method."""
    receiver = None
    bound = isinstance(fn, types.MethodType)
    if bound:
        receiver, fn = fn.__self__, fn.__func__
    if not isinstance(fn, types.FunctionType):
        raise Error("E101", "Expected a Python function or bound method", Span("<unknown>"))

    code = fn.__code__
    path = Path(code.co_filename)
    where = Span(path.name, code.co_firstlineno, 1, code.co_firstlineno, 1)
    if code.co_name == "<lambda>":
        raise Error("E101", "Lambda functions are unsupported", where, "Use a def statement.")
    if not path.is_file():
        raise Error(
            "E101", "Function source is unavailable", where, "Define the function in a Python file."
        )

    parsed = _parse(path)
    found = [
        n
        for n in ast.walk(parsed.tree)
        if isinstance(n, _FUNCTIONS)
        and n.name == code.co_name
        and min([n.lineno, *(d.lineno for d in n.decorator_list)]) == code.co_firstlineno
    ]
    # Comparing code rejects files edited since import and exec with a borrowed filename.
    if len(found) != 1 or not _contains(parsed.code, code):
        raise Error("E101", "Function does not match one definition in its source file", where)
    node = found[0]

    def reject(message: str, at: ast.AST = node) -> NoReturn:
        raise Error("E101", message, parsed.span(at))

    if isinstance(node, ast.AsyncFunctionDef):
        reject("Async functions are unsupported")
    if code.co_flags & inspect.CO_GENERATOR:
        reject("Generator functions are unsupported")
    if node.decorator_list:
        reject("Decorated functions are unsupported", node.decorator_list[0])
    if "__wrapped__" in vars(fn):
        reject("Wrapped functions are unsupported")
    args = node.args
    if (
        args.posonlyargs
        or args.vararg
        or args.kwonlyargs
        or args.kwarg
        or args.defaults
        or fn.__defaults__
        or fn.__kwdefaults__
        or getattr(node, "type_params", None)
    ):
        reject("Only plain positional parameters without defaults are supported")
    if bound and not args.args:
        reject("Bound method has no receiver parameter")

    _private_names(parsed.tree, node)
    env = {**fn.__builtins__, **fn.__globals__}
    for name, cell in zip(code.co_freevars, fn.__closure__ or (), strict=True):
        try:
            env[name] = cell.cell_contents
        except ValueError:
            reject(f"Closure variable {name!r} has no value")
    return Source(node, env, receiver, parsed.file, parsed.lines, frozenset(code.co_varnames), fn)


class _Scope:
    def __init__(self, parent: _Scope | None = None, kind: str = "module"):
        self.parent, self.kind = parent, kind
        self.module: _Scope = parent.module if parent else self
        self.bindings: dict[str, list[tuple[str, ast.AST]]] = {}
        self.globals: set[str] = set()
        self.nonlocals: set[str] = set()

    def bind(self, name: str, node: ast.AST, kind: str = "other") -> None:
        scope = self
        if name in self.globals:
            scope = self.module
        elif name in self.nonlocals and self.parent:
            scope = self.parent
        scope.bindings.setdefault(name, []).append((kind, node))

    def kinds(self, name: str) -> set[str]:
        scope: _Scope | None = self.module if name in self.globals else self
        while scope:
            # Functions cannot see names in an enclosing class body.
            if name in scope.bindings and (scope is self or scope.kind != "class"):
                return {kind for kind, _ in scope.bindings[name]}
            scope = scope.parent
        return set()


class _Names(ast.NodeVisitor):
    """Record bindings and possible uses of run in each lexical scope."""

    def __init__(self, tree: ast.Module):
        self.scope = self.module = _Scope()
        self.uses: list[tuple[_Scope, str, str, ast.AST]] = []
        self.visit(tree)

    def run_uses(self) -> list[ast.AST]:
        return [node for scope, name, kind, node in self.uses if kind in scope.kinds(name)]

    def inside(self, kind: str, nodes: list[ast.AST]) -> None:
        outer, self.scope = self.scope, _Scope(self.scope, kind)
        for node in nodes:
            self.visit(node)
        self.scope = outer

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            self.uses.append((self.scope, node.id, "run", node))
        else:
            self.scope.bind(node.id, node)

    def visit_Attribute(self, node):
        if node.attr == "run" and isinstance(node.value, ast.Name):
            self.uses.append((self.scope, node.value.id, "package", node))
        self.visit(node.value)

    def visit_Import(self, node):
        for item in node.names:
            name = item.asname or item.name.split(".")[0]
            package = item.name == "p4py" or (name == "p4py" and not item.asname)
            self.scope.bind(name, node, "package" if package else "other")

    def visit_ImportFrom(self, node):
        ours = node.module == "p4py" and not node.level
        for item in node.names:
            if ours and item.name in ("run", "*"):
                self.scope.bind(item.asname or "run", node, "run")
            elif item.name != "*":
                self.scope.bind(item.asname or item.name, node)

    def visit_FunctionDef(self, node):
        self.scope.bind(node.name, node)
        args = node.args
        params = [
            *args.posonlyargs,
            *args.args,
            *args.kwonlyargs,
            *filter(None, (args.vararg, args.kwarg)),
        ]
        for item in (
            *node.decorator_list,
            *args.defaults,
            *args.kw_defaults,
            node.returns,
            *(p.annotation for p in params),
        ):
            if item:
                self.visit(item)
        self.inside("function", [*(ast.Name(p.arg, ast.Store()) for p in params), *node.body])

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        args = node.args
        for item in filter(None, (*args.defaults, *args.kw_defaults)):
            self.visit(item)
        params = [
            *args.posonlyargs,
            *args.args,
            *args.kwonlyargs,
            *filter(None, (args.vararg, args.kwarg)),
        ]
        self.inside("function", [*(ast.Name(p.arg, ast.Store()) for p in params), node.body])

    def visit_ClassDef(self, node):
        self.scope.bind(node.name, node)
        for item in (*node.decorator_list, *node.bases, *node.keywords):
            self.visit(item)
        self.inside("class", node.body)

    def visit_ListComp(self, node):
        first, *rest = node.generators
        self.visit(first.iter)
        values = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        self.inside("comprehension", [first.target, *first.ifs, *rest, *values])

    visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_ListComp

    def visit_NamedExpr(self, node):
        scope = self.scope
        while scope.kind == "comprehension":
            scope = scope.parent
        scope.bind(node.target.id, node)
        self.visit(node.value)

    def visit_Global(self, node):
        self.scope.globals.update(node.names)

    def visit_Nonlocal(self, node):
        self.scope.nonlocals.update(node.names)

    def visit_ExceptHandler(self, node):
        if node.name:
            self.scope.bind(node.name, node)
        self.generic_visit(node)

    visit_MatchAs = visit_MatchStar = visit_ExceptHandler

    def visit_MatchMapping(self, node):
        if node.rest:
            self.scope.bind(node.rest, node)
        self.generic_visit(node)


def check_registration(path: Path) -> Span:
    """Return the span of the only guarded run call, without executing the file."""
    parsed = _parse(path)
    names = _Names(parsed.tree)
    bindings = names.module.bindings

    def reject(message: str, at: ast.AST | None, hint: str = _HINT) -> NoReturn:
        raise Error("E001", message, parsed.span(at) if at else Span(parsed.file), hint)

    for name, bound in bindings.items():
        other = [node for kind, node in bound if kind == "other"]
        if other and (len(other) < len(bound) or name == "__name__"):
            reject(f"{name!r} is rebound", other[0], "Use a different name.")

    uses = names.run_uses()
    last = parsed.tree.body[-1] if parsed.tree.body else None
    if not isinstance(last, ast.If) or ast.dump(last.test) != _GUARD:
        if uses:
            reject("run must be called in a final main guard", uses[0])
        reject("Missing run registration", last)
    if last.orelse:
        reject("The main guard cannot have an else branch", last.orelse[0])
    statement = last.body[0]
    call = statement.value if isinstance(statement, ast.Expr) else None
    if not isinstance(call, ast.Call) or call.func not in uses:
        reject("The main guard must directly call run imported from p4py", statement)
    extra = [node for node in uses if node is not call.func]
    if extra:
        reject("run may be used only once, in the final main guard", extra[0])
    if len(last.body) != 1:
        reject("The main guard must contain only the run call", last.body[1])
    if len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.Name):
        reject("run takes one callback name", call)
    callback = bindings.get(call.args[0].id)
    if callback and isinstance(callback[-1][1], ast.AsyncFunctionDef):
        reject("The callback cannot be async", callback[-1][1], "Use a regular def.")
    return parsed.span(call)
