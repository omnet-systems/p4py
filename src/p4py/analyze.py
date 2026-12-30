"""Analyze reachable Python syntax without evaluating the packet function."""
from __future__ import annotations

import ast
from dataclasses import dataclass, replace
from typing import NoReturn

from .diagnostics import Error
from .ir import Branch, Expr, Finish, Interval, Operation, Plan
from .source import Source, resolve
from .values import MAX_PORT, Port, drop, send

_PACKET = object()
_PORTS = Interval(0, MAX_PORT)
_COMPARISONS = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=",
                ast.Gt: ">", ast.GtE: ">="}


def literal(value: int) -> Expr:
    return Expr("constant", (int(value),), type(value), Interval(value, value),
                max(1, value.bit_length()))


@dataclass
class Path:
    """One live continuation. A return leaves no continuation in that path."""
    ops: list[Operation]
    names: dict[str, object]

    def fork(self, ops: list[Operation]) -> Path:
        return replace(self, ops=ops, names=self.names.copy())


class Analyzer:
    def __init__(self, source: Source):
        self.source = source
        self.callers = [source.node.name]
        self.plan = Plan(source.span(source.node))
        self.budget = 4096

    def fail(self, node: ast.AST, message: str, code="E101", hint="") -> NoReturn:
        chain = " -> ".join(self.callers)
        raise Error(code, f"{chain}: {message}", self.source.span(node), hint)

    def analyze(self) -> Plan:
        func = self.source.node
        params = func.args.args
        args = [_PACKET]
        if self.source.receiver is not None:
            args.insert(0, self.source.receiver)
        if len(params) != len(args):
            self.fail(func, "Callback must accept exactly one packet", "E001")
        path = Path(self.plan.operations, {p.arg: arg for p, arg in zip(params, args)})
        if self.block(func.body, [path]):
            self.fail(func, "Callback can fall through without a decision", "E002",
                      "Return send(port) or drop() on every path.")
        return self.plan

    def block(self, statements: list[ast.stmt], paths: list[Path]) -> list[Path]:
        for statement in statements:
            paths = [next_path for path in paths for next_path in self.statement(statement, path)]
        return paths

    def statement(self, node: ast.stmt, path: Path) -> list[Path]:
        self.budget -= 1
        if self.budget < 0:
            self.fail(node, "Control-flow expansion exceeds the target budget", "E301")
        if isinstance(node, ast.Return):
            value = self.expr(node.value, path) if node.value else None
            if not isinstance(value, Finish):
                self.fail(node, "Callback must return a decision", "E002")
            path.ops.append(value)
            return []
        if isinstance(node, ast.If):
            yes, no = self.split(node.test, path)
            return self.block(node.body, yes) + self.block(node.orelse, no)
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                path.names[target.id] = self.expr(node.value, path)
                return [path]
        if isinstance(node, ast.Pass):
            return [path]
        if (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str) and node is self.source.node.body[0]):
            return [path]  # docstring
        self.fail(node, f"Unsupported statement {type(node).__name__}")

    def split(self, node: ast.expr, path: Path) -> tuple[list[Path], list[Path]]:
        test = self.expr(node, path)
        if not isinstance(test, Expr) or test.kind is not bool:
            self.fail(node, "Expected a boolean condition")
        if test.op == "constant":
            return ([path], []) if test.args[0] else ([], [path])
        branch = Branch(self.source.span(node), test)
        path.ops.append(branch)
        return [path.fork(branch.yes)], [path.fork(branch.no)]

    def expr(self, node: ast.expr, path: Path):
        if isinstance(node, ast.Name):
            if node.id in path.names:
                return path.names[node.id]
            if node.id not in self.source.env:
                self.fail(node, f"Unknown name {node.id}")
            value = self.source.env[node.id]
            if type(value) in (bool, int, Port):
                return literal(value)
            return value
        if isinstance(node, ast.Constant):
            if type(node.value) in (int, bool):
                return literal(node.value)
            if node.value is None:
                return None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            value = self.expr(node.operand, path)
            if isinstance(value, Expr) and value.op == "constant" and value.kind is int:
                return literal(-value.args[0])
        if isinstance(node, ast.Attribute):
            receiver = self.expr(node.value, path)
            if receiver is _PACKET and node.attr == "ingress":
                return Expr("ingress", (), Port, _PORTS, 9)
            import p4py
            if receiver is p4py and node.attr in ("send", "drop"):
                return getattr(receiver, node.attr)
            self.fail(node, f"Unsupported attribute {node.attr}")
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left = self.expr(node.left, path)
            right = self.expr(node.comparators[0], path)
            op = _COMPARISONS.get(type(node.ops[0]))
            if op and isinstance(left, Expr) and isinstance(right, Expr):
                if (left.kind is bool) != (right.kind is bool):
                    self.fail(node, "Cannot compare integers and booleans")
                return Expr(op, (left, right), bool, Interval(0, 1), 1)
        if isinstance(node, ast.Call):
            target = self.expr(node.func, path)
            if node.keywords:
                self.fail(node, "Expected positional arguments")
            if target is drop and not node.args:
                return Finish(self.source.span(node), None)
            if target is send and len(node.args) == 1:
                port = self.expr(node.args[0], path)
                if (not isinstance(port, Expr) or port.kind not in (int, Port)
                        or not port.bounds.within(_PORTS)):
                    inferred = port.bounds if isinstance(port, Expr) else type(port).__name__
                    self.fail(node, f"Expected integer port {_PORTS}, inferred {inferred}", "E102")
                return Finish(self.source.span(node), port)
            self.fail(node, "Unsupported call or arguments")
        self.fail(node, f"Unsupported expression {type(node).__name__}")


def analyze(callback) -> Plan:
    return Analyzer(resolve(callback)).analyze()
