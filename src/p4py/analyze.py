"""Path-sensitive type checking, static call resolution and typed packet operations.

Expressions yield (path, value) pairs. Inlining a helper with early returns can
split the caller's path. Python objects never execute during packet analysis.
"""

from __future__ import annotations

import ast
import inspect
import re
from dataclasses import dataclass, field, replace
from enum import IntEnum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from types import FunctionType, MethodType, ModuleType
from typing import NoReturn

from .control import describe
from .diagnostics import Error
from .headers import LAYERS, TRANSPORTS, VLAN, Ethernet
from .ir import (
    Branch,
    Count,
    Expr,
    ExpressionLimit,
    Finish,
    Interval,
    Lookup,
    Operation,
    Plan,
    Save,
    TagEdit,
    checksum_updates,
)
from .protocols import protocols
from .ranges import NUMERIC, PORTS, SCALARS, Facts, literal, predicate, unsigned
from .resources import Counter, Map, PrefixMap, record_fields
from .source import Binding, Source, resolve
from .values import Port, drop, send
from .widths import is_unsigned_type

_PACKET = object()
_PENDING = object()
_BREAK = object()
_CONTINUE = object()
_UNROLL = 64
_MISSING = object()
_COMPARISONS = {
    ast.Eq: "==",
    ast.NotEq: "!=",
    ast.Lt: "<",
    ast.LtE: "<=",
    ast.Gt: ">",
    ast.GtE: ">=",
}


@dataclass(frozen=True)
class View:
    layer: str
    generation: int


@dataclass(frozen=True)
class Stack:
    generation: int


@dataclass(frozen=True)
class Tag:
    fields: tuple[Expr, Expr, Expr]


@dataclass(frozen=True)
class OptionalValue:
    condition: Expr
    value: object


@dataclass(frozen=True)
class Record:
    kind: type
    members: dict[str, Expr]


@dataclass(frozen=True)
class Method:
    receiver: object
    function: object


@dataclass
class Path:
    ops: list[Operation]
    names: dict[str, object]
    facts: Facts = field(default_factory=Facts)
    applied: frozenset[str] = frozenset()
    edits: dict[tuple[str, str], Expr] = field(default_factory=dict)
    result: object = _PENDING
    generation: int = 0
    tag_edit: TagEdit | None = None

    def fork(self, ops: list[Operation]) -> Path:
        return replace(
            self, ops=ops, names=self.names.copy(), facts=self.facts.copy(), edits=self.edits.copy()
        )


Outcomes = list[tuple[Path, object]]


class Analyzer:
    def __init__(self, source: Source):
        self.source = source
        self.stack = [source]
        self.plan = Plan(source.span(source.node))
        self.bindings = {}
        self.captures = {}
        self.budget = 4096
        self.capture_code(source)

    def capture_code(self, source):
        fn = source.fn
        self.captures[fn, None] = Binding(
            source.node.name, source.span(source.node), fn.__code__, lambda: fn.__code__
        )

    def fail(self, node: ast.AST, message: str, code="E101", hint="") -> NoReturn:
        chain = " -> ".join(src.node.name for src in self.stack)
        raise Error(code, f"{chain}: {message}", self.source.span(node), hint)

    def charge(self, node: ast.AST):
        self.budget -= 1
        if self.budget < 0:
            self.fail(node, "Control-flow expansion exceeds the target budget", "E301")

    def analyze(self) -> Plan:
        func = self.source.node
        params = func.args.args
        args = [_PACKET]
        if self.source.receiver is not None:
            args.insert(0, self.source.receiver)
        if len(params) != len(args):
            self.fail(func, "Callback must accept exactly one packet", "E001")
        path = Path(self.plan.operations, {p.arg: arg for p, arg in zip(params, args, strict=True)})
        for end in self.block(func.body, [path]):
            if not isinstance(end.result, Finish):
                self.fail(
                    func,
                    "Callback can fall through without a decision",
                    "E002",
                    "Return send(port) or drop() on every path.",
                )
            edits = ()
            if end.result.port is not None:
                edits = tuple((layer, name, expr) for (layer, name), expr in end.edits.items())
                self.plan.updates.update(checksum_updates(edits))
            tag_edit = end.tag_edit if end.result.port is not None else None
            end.ops.append(replace(end.result, edits=edits, tag_edit=tag_edit))
        return self.plan

    def block(self, statements: list[ast.stmt], paths: list[Path]) -> list[Path]:
        for statement in statements:
            next_paths = []
            for path in paths:
                if path.result is _PENDING:
                    try:
                        next_paths.extend(self.statement(statement, path))
                    except ExpressionLimit as exc:
                        self.fail(statement, str(exc), "E301")
                else:
                    next_paths.append(path)
            paths = next_paths
        return paths

    def statement(self, node: ast.stmt, path: Path) -> list[Path]:
        self.charge(node)
        if isinstance(node, ast.Return):
            outcomes = self.evaluate(node.value, path) if node.value else [(path, None)]
            for end, value in outcomes:
                if len(self.stack) == 1 and not isinstance(value, Finish):
                    self.fail(node, "Callback must return a decision", "E002")
                end.result = value
            return [end for end, _ in outcomes]
        if isinstance(node, ast.If):
            yes, no = self.split(node.test, path)
            return self.block(node.body, yes) + self.block(node.orelse, no)
        if isinstance(node, ast.Match):
            return self.match_cases(node, path)
        if isinstance(node, ast.For):
            return self.unroll(node, path)
        if isinstance(node, (ast.Break, ast.Continue)):
            path.result = _BREAK if isinstance(node, ast.Break) else _CONTINUE
            return [path]
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            outcomes = self.evaluate(node.value, path)
            for target in targets:
                outcomes = [
                    (assigned, value)
                    for p, value in outcomes
                    for assigned in self.assign(target, value, p)
                ]
            return [end for end, _ in outcomes]
        if isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Attribute) and any(
                isinstance(n, ast.Call) for n in ast.walk(node.target)
            ):
                self.fail(node.target, "Bind the header to a local before augmented assignment")
            paths = []
            for first, old in self.evaluate(node.target, path):
                for end, other in self.evaluate(node.value, first):
                    value = self.binary(node, old, other, end)
                    paths.extend(self.assign(node.target, value, end))
            return paths
        if isinstance(node, ast.Pass):
            return [path]
        if isinstance(node, ast.Expr):
            if (
                isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                and node is self.source.node.body[0]
            ):
                return [path]
            if isinstance(node.value, ast.Call):
                outcomes = self.evaluate(node.value, path)
                if any(isinstance(v, Finish) for _, v in outcomes):
                    self.fail(node, "A decision must be returned", "E002")
                return [end for end, _ in outcomes]
        self.fail(node, f"Unsupported statement {type(node).__name__}")

    def unroll(self, node: ast.For, path: Path):
        if not isinstance(node.target, ast.Name):
            self.fail(node.target, "Use one local name as the loop target")
        results = []
        for start, sequence in self.evaluate(node.iter, path):
            if type(sequence) not in (tuple, range):
                self.fail(node.iter, "Expected a constant range or tuple")
            self.check_length(sequence, node.iter)
            pending = [start]
            for item in sequence:
                if not pending:
                    break
                for p in pending:
                    p.names[node.target.id] = self.constant(item)
                ends = self.block(node.body, pending)
                pending = []
                for end in ends:
                    if end.result is _BREAK:
                        end.result = _PENDING
                        results.append(end)
                    elif end.result is _CONTINUE or end.result is _PENDING:
                        end.result = _PENDING
                        pending.append(end)
                    else:
                        results.append(end)
            results.extend(self.block(node.orelse, pending))
        return results

    def check_length(self, sequence, node):
        try:
            if len(sequence) <= _UNROLL:
                return
        except OverflowError:
            pass
        self.fail(node, f"Sequence exceeds the {_UNROLL}-item expansion limit", "E301")

    def constant(self, value, node=None):
        if type(value) is IPv6Address and value.scope_id is not None:
            self.fail(
                node or self.source.node, "IPv6 scope IDs have no wire representation", "E102"
            )
        if isinstance(value, IntEnum):
            return literal(int.__index__(value))
        return literal(value) if type(value) in SCALARS else value

    def patterns(self, pattern, path):
        if isinstance(pattern, ast.MatchOr):
            return [v for alternative in pattern.patterns for v in self.patterns(alternative, path)]
        if isinstance(pattern, ast.MatchValue):
            if not isinstance(pattern.value, (ast.Constant, ast.Attribute)):
                self.fail(pattern, "Expected a literal or an integer enum member")
            results = self.evaluate(pattern.value, path)
            if len(results) == 1:
                value = results[0][1]
                if isinstance(value, Expr) and value.op == "constant" and value.kind in NUMERIC:
                    return [value]
        self.fail(pattern, "Expected a literal, an integer enum or a wildcard pattern")

    def match_cases(self, node: ast.Match, path: Path):
        results = []
        for start, subject in self.evaluate(node.subject, path):
            subject = self.required(subject, node.subject, start)
            if not isinstance(subject, Expr):
                self.fail(node.subject, "Expected a scalar match subject")
            if subject.kind in NUMERIC:
                self.unsigned_operand(subject, node.subject, start)
            unmatched = [start]
            for case in node.cases:
                pattern = case.pattern
                if case.guard:
                    self.fail(case.guard, "Match guards are unsupported")
                if (
                    isinstance(pattern, ast.MatchAs)
                    and not pattern.name
                    and pattern.pattern is None
                ):
                    results.extend(self.block(case.body, unmatched))
                    unmatched = []
                    break
                if subject.kind not in NUMERIC:
                    self.fail(pattern, "Expected an integer pattern", "E102")
                for value in self.patterns(pattern, start):
                    test = predicate("==", subject, value)
                    pending = []
                    for candidate in unmatched:
                        yes, no = self.partition(pattern, candidate, test)
                        results.extend(self.block(case.body, yes))
                        pending.extend(no)
                    unmatched = pending
            if unmatched:
                self.fail(node, "Non-exhaustive match requires a wildcard case", "E002")
        return results

    def assign(self, target, value, path):
        if isinstance(target, ast.Name):
            path.names[target.id] = value
            return [path]
        if isinstance(target, ast.Attribute):
            paths = []
            for end, receiver in self.evaluate(target.value, path):
                receiver = self.required(receiver, target, end)
                if not isinstance(receiver, View):
                    self.fail(target, "Only packet fields can be mutated")
                self.write(target, receiver, value, end)
                paths.append(end)
            return paths
        self.fail(target, "Unsupported assignment target")

    def write(self, node: ast.Attribute, view: View, value, path: Path):
        layer, name = view.layer, node.attr
        spec = self.plan.layouts[layer].layout.get(name)
        if not spec or not spec.writable:
            self.fail(node, f"Cannot edit {layer}.{name} on this target", "E301")
        if (
            layer == "ipv4"
            and name in ("src", "dst")
            and not path.facts.truth.get(predicate("valid", "tcp"))
        ):
            self.fail(
                node,
                "An IPv4 address edit needs a proven TCP header for checksum repair",
                "E301",
                "Return early if packet.tcp is None.",
            )
        value = self.required(value, node, path)
        expected = unsigned(spec.bits)
        if not isinstance(value, Expr) or (
            value.kind is not spec.kind and not (spec.kind is int and value.kind in NUMERIC)
        ):
            self.fail(node, f"Expected {spec.kind.__name__} for {layer}.{name}", "E102")
        inferred = path.facts.bounds(value)
        if not inferred.within(expected):
            self.fail(node, f"Expected {layer}.{name} in {expected}, inferred {inferred}", "E102")
        # Preserve Python value semantics. Reads through any header alias see the
        # new temporary, while already evaluated scalars retain the old value.
        temp = Expr("temp", (len(self.plan.temporaries),), spec.kind, inferred, spec.bits)
        self.plan.temporaries.append(temp)
        path.ops.append(Save(self.source.span(node), temp, value))
        path.edits[layer, name] = temp

    def split(self, node: ast.expr, path: Path) -> tuple[list[Path], list[Path]]:
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            yes, no = self.split(node.operand, path)
            return no, yes
        if isinstance(node, ast.BoolOp):
            is_and = isinstance(node.op, ast.And)
            pending, short = [path], []
            for operand in node.values:
                following = []
                for p in pending:
                    yes, no = self.split(operand, p)
                    following.extend(yes if is_and else no)
                    short.extend(no if is_and else yes)
                pending = following
            return (pending, short) if is_and else (short, pending)
        yes, no = [], []
        for end, test in self.evaluate(node, path):
            test = self.condition(test, node, end)
            positive, negative = self.partition(node, end, test)
            yes.extend(positive)
            no.extend(negative)
        return yes, no

    def condition(self, test, node, path):
        test = self.required(test, node, path)
        if not isinstance(test, Expr):
            self.fail(node, "Expected a boolean or numeric condition")
        if test.kind in NUMERIC:
            self.unsigned_operand(test, node, path)
            return predicate("!=", test, literal(0))
        if test.kind is not bool:
            self.fail(node, "Expected a boolean condition")
        return test

    def boolean(self, node: ast.BoolOp, path: Path):
        # Python 'and' and 'or' return operands. Only evaluate the next operand
        # on paths where it is actually needed.
        paths, results = [path], []
        for operand in node.values[:-1]:
            following = []
            for p in paths:
                for end, value in self.evaluate(operand, p):
                    test = self.condition(value, operand, end)
                    yes, no = self.partition(operand, end, test)
                    if isinstance(node.op, ast.Or):
                        yes, no = no, yes
                    following.extend(yes)
                    results.extend((finished, value) for finished in no)
            paths = following
        results.extend(pair for p in paths for pair in self.evaluate(node.values[-1], p))
        return results

    def partition(self, node, path, test):
        branch = Branch(self.source.span(node), test)
        positive, negative = path.fork(branch.yes), path.fork(branch.no)
        can_true = positive.facts.assume(test, True)
        can_false = negative.facts.assume(test, False)
        if can_true and can_false:
            path.ops.append(branch)
        else:
            positive.ops = negative.ops = path.ops
        return ([positive] if can_true else []), ([negative] if can_false else [])

    def required(self, value, node: ast.AST, path: Path):
        ref = value.value if isinstance(value, OptionalValue) else value
        if isinstance(ref, (View, Stack)) and ref.generation != path.generation:
            self.fail(
                node,
                "Header alias used after a structural edit",
                "E201",
                "Read the layer from the packet again.",
            )
        if not isinstance(value, OptionalValue):
            return value
        if value.condition != literal(True) and not path.facts.truth.get(value.condition):
            if isinstance(value.value, View):
                name = value.value.layer
                label = {"ipv4": "IPv4", "ipv6": "IPv6"}.get(name, name.upper())
                hint = f"Return early when packet.{name} is None."
            else:
                label = "Lookup result"
                hint = "Return early when the lookup result is None."
            self.fail(node, f"{label} may be absent", "E201", hint)
        return value.value

    def resource_name(self, node, resource):
        # One object denotes one piece of state, even across import aliases.
        for name, bound in self.bindings.items():
            if bound is resource:
                return name
        name = next((n for src in self.stack for n, v in src.env.items() if v is resource), None)
        if (
            name is None
            or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name)
            or name in self.bindings
        ):
            self.fail(node, "Expected an unambiguous module binding for the resource", "E301")
        self.bindings[name] = resource
        return name

    def lookup(self, node: ast.Call, resource: Map, key, path: Path):
        span = self.source.span(node)
        name = self.resource_name(node, resource)
        if name in path.applied:
            self.fail(node, "This target only supports one lookup per table per path", "E301")
        path.applied |= {name}
        table = self.plan.tables.setdefault(name, describe(name, resource, span))
        key = self.required(key, node, path)
        numeric = (
            isinstance(key, Expr)
            and key.kind in NUMERIC
            and table.key.kind in NUMERIC
            and path.facts.bounds(key).within(
                PORTS if table.key.kind is Port else unsigned(table.key.bits)
            )
        )
        if not isinstance(key, Expr) or (not numeric and key.kind is not table.key.kind):
            self.fail(node, f"Expected a {table.key.kind.__name__} map key", "E102")
        path.ops.append(Lookup(span, table, key))
        parameters = {}
        for param in table.parameters:
            bounds = PORTS if param.kind is Port else unsigned(param.bits)
            parameters[param.name] = Expr(
                "parameter", (table.symbol, param.name), param.kind, bounds, param.bits
            )
        if record_fields(resource.value_type):
            value = Record(resource.value_type, parameters)
        else:
            value = parameters["value"]
        return OptionalValue(predicate("present", table.symbol), value)

    def evaluate(self, node: ast.expr, path: Path) -> Outcomes:
        self.charge(node)
        if isinstance(node, ast.Name):
            if node.id in path.names:
                return [(path, path.names[node.id])]
            if node.id in self.source.local_names or node.id not in self.source.env:
                self.fail(node, f"Unbound name {node.id}")
            value = self.source.env[node.id]
            self.captures[self.source.fn, node.id] = self.source.binding(node.id, node)
            return [(path, self.constant(value, node))]
        if isinstance(node, ast.Constant):
            if type(node.value) in (int, bool):
                return [(path, literal(node.value))]
            if node.value is None:
                return [(path, None)]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            results = []
            for end, operand in self.evaluate(node.operand, path):
                if (
                    not isinstance(operand, Expr)
                    or operand.op != "constant"
                    or operand.kind is not int
                ):
                    self.fail(node, "Unary minus requires an integer constant")
                results.append((end, literal(-operand.args[0])))
            return results
        if isinstance(node, ast.BoolOp):
            return self.boolean(node, path)
        if isinstance(node, ast.Tuple):
            self.check_length(node.elts, node)
            items = [(path, ())]
            for element in node.elts:
                items = [
                    (p, values + (v,))
                    for end, values in items
                    for p, v in self.evaluate(element, end)
                ]
            return items
        if isinstance(node, ast.Attribute):
            return [
                (p, self.attribute(node, self.required(obj, node, p), p))
                for p, obj in self.evaluate(node.value, path)
            ]
        if isinstance(node, ast.Subscript):
            results = []
            for end, obj in self.evaluate(node.value, path):
                if type(obj) in (tuple, dict):
                    for p, key in self.evaluate(node.slice, end):
                        if (
                            not isinstance(key, Expr)
                            or key.op != "constant"
                            or key.kind not in NUMERIC
                        ):
                            self.fail(
                                node, "A compile-time collection needs a constant integer index"
                            )
                        index = key.args[0]
                        try:
                            value = obj[index]
                        except (IndexError, KeyError):
                            self.fail(node, f"Missing compile-time item {index}", "E102")
                        if type(obj) is dict:
                            self.captures[id(obj), index] = Binding(
                                f"item {index}",
                                self.source.span(node),
                                value,
                                lambda d=obj, k=index: d.get(k, _MISSING),
                            )
                        results.append((p, self.constant(value, node)))
                    continue
                if not isinstance(self.required(obj, node, end), Stack):
                    self.fail(node, "Expected a bounded header stack")
                if (
                    not isinstance(node.slice, ast.Constant)
                    or type(node.slice.value) is not int
                    or node.slice.value not in (0, 1)
                ):
                    self.fail(node, "VLAN stack index must be 0 or 1", "E301")
                name = ("vlan", "vlan2")[node.slice.value]
                results.append((end, self.layer(name, end)))
            return results
        if isinstance(node, ast.Compare):
            operands = self.evaluate(node.left, path)
            results = []
            for i, (operator, other) in enumerate(zip(node.ops, node.comparators, strict=True)):
                following = []
                for p, left in operands:
                    for end, right in self.evaluate(other, p):
                        test = self.compare(node, operator, left, right, end)
                        if i == len(node.ops) - 1:
                            results.append((end, test))
                        else:
                            yes, no = self.partition(node, end, test)
                            following.extend((y, right) for y in yes)
                            results.extend((n, literal(False)) for n in no)
                operands = following
            return results
        if isinstance(node, ast.BinOp):
            return [
                (end, self.binary(node, left, right, end))
                for first, left in self.evaluate(node.left, path)
                for end, right in self.evaluate(node.right, first)
            ]
        if isinstance(node, ast.Call):
            results = []
            for current, target in self.evaluate(node.func, path):
                if target is VLAN:
                    results.extend(self.make_tag(node, current))
                    continue
                if node.keywords:
                    self.fail(node, "Expected positional arguments")
                args = [(current, [])]
                for arg in node.args:
                    args = [
                        (end, [*values, value])
                        for p, values in args
                        for end, value in self.evaluate(arg, p)
                    ]
                for end, values in args:
                    results.extend(self.call(node, target, values, end))
            return results
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            yes, no = self.split(node, path)
            return [(p, literal(True)) for p in yes] + [(p, literal(False)) for p in no]
        if isinstance(node, ast.IfExp):
            yes, no = self.split(node.test, path)
            return [pair for p in yes for pair in self.evaluate(node.body, p)] + [
                pair for p in no for pair in self.evaluate(node.orelse, p)
            ]
        self.fail(node, f"Unsupported expression {type(node).__name__}")

    def unsigned_operand(self, value, node, path):
        bounds = path.facts.bounds(value)
        if value.op != "constant" and bounds.low < 0:
            self.fail(
                node,
                f"Expected an unsigned expression, inferred {bounds}",
                "E102",
                "Guard the operands before subtracting.",
            )

    def compare(self, node, operator, left, right, path):
        if isinstance(operator, (ast.Is, ast.IsNot)) and (left is None or right is None):
            optional = right if left is None else left
            if not isinstance(optional, OptionalValue):
                self.fail(node, "Only optional values may be checked for None")
            cond = optional.condition
            return predicate("not", cond) if isinstance(operator, ast.Is) else cond
        left, right = self.required(left, node, path), self.required(right, node, path)
        if isinstance(operator, (ast.In, ast.NotIn)) and type(right) is tuple:
            self.check_length(right, node)
            options = tuple(self.constant(v) for v in right)
            if not isinstance(left, Expr) or not all(
                isinstance(v, Expr)
                and v.op == "constant"
                and (v.kind is left.kind or (v.kind in NUMERIC and left.kind in NUMERIC))
                for v in options
            ):
                self.fail(node, "Expected a tuple of compatible constants", "E102")
            self.unsigned_operand(left, node.left, path)
            bounds = path.facts.bounds(left)
            options = tuple(v for v in options if v.bounds.within(bounds))
            if not options:
                return literal(isinstance(operator, ast.NotIn))
            test = predicate("one_of", left, options)
            return predicate("not", test) if isinstance(operator, ast.NotIn) else test
        if isinstance(operator, (ast.In, ast.NotIn)) and type(right) in (IPv4Network, IPv6Network):
            kind = IPv4Address if type(right) is IPv4Network else IPv6Address
            if not isinstance(left, Expr) or left.kind is not kind:
                self.fail(node, f"Expected a {kind.__name__} for membership", "E102")
            network = predicate("network", left, int(right.netmask), int(right.network_address))
            return predicate("not", network) if isinstance(operator, ast.NotIn) else network
        op = _COMPARISONS.get(type(operator))
        if op and isinstance(left, Expr) and isinstance(right, Expr):
            self.unsigned_operand(left, node, path)
            self.unsigned_operand(right, node, path)
            if left.kind is not right.kind and not (left.kind in NUMERIC and right.kind in NUMERIC):
                self.fail(node, "Comparison requires compatible operands", "E102")
            if left.kind not in NUMERIC and op not in ("==", "!="):
                self.fail(node, "Comparison requires integer operands")
            # A comparison may be stored or embedded in a larger expression.
            # Fold disjoint ranges here, before P4 can coerce e.g. -1 to 255.
            test = predicate(op, left, right)
            for truth in (True, False):
                if not path.facts.copy().assume(test, truth):
                    return literal(not truth)
            return test
        self.fail(node, "Unsupported comparison")

    def binary(self, node, left, right, path):
        left, right = self.required(left, node, path), self.required(right, node, path)
        if not all(isinstance(v, Expr) and v.kind in NUMERIC for v in (left, right)):
            self.fail(node, "Arithmetic requires integer operands", "E102")
        a, b = path.facts.bounds(left), path.facts.bounds(right)
        if isinstance(node.op, ast.Add):
            op, bounds = "+", Interval(a.low + b.low, a.high + b.high)
        elif isinstance(node.op, ast.Sub):
            op, bounds = "-", Interval(a.low - b.high, a.high - b.low)
        elif isinstance(node.op, ast.BitAnd):
            if left.op == right.op == "constant":
                return literal(a.low & b.low)
            op, bounds = "&", Interval(0, min(a.high, b.high))
        else:
            self.fail(node, f"Unsupported operator {type(node.op).__name__}")
        if left.op == right.op == "constant":
            return literal(bounds.low)
        if a.low < 0 or b.low < 0:
            self.fail(node, "Signed hardware operands are unsupported", "E102")
        width = max(left.width, right.width, bounds.high.bit_length())
        if width > 128:
            self.fail(node, f"Arithmetic expression needs {width} bits", "E301")
        return Expr(op, (left, right), int, bounds, width)

    def layer(self, name, path):
        if name in ("vlan", "vlan2"):
            self.plan.layers.update(("vlan", "vlan2"))
            if path.tag_edit is not None:
                if name == "vlan2":
                    return OptionalValue(literal(False), View(name, path.generation))
                if path.tag_edit.fields is not None:
                    return OptionalValue(literal(True), View(name, path.generation))
                name = "vlan2"  # Removing the outer tag exposes the original inner tag.
        elif name in ("tcp", "udp", "icmpv4", "icmpv6"):
            # Reading UDP only under an IPv4 guard must not make an unrelated
            # IPv6 branch reject malformed UDP, even when both IP layers occur.
            families = {
                family: path.facts.truth.get(predicate("valid", family)) for family in TRANSPORTS
            }
            possible = [
                family
                for family, present in families.items()
                if present is not False
                and (present or not any(families.values()))
                and name in TRANSPORTS[family].values()
            ]
            if not possible:
                return OptionalValue(literal(False), View(name, path.generation))
            self.plan.layers.update(possible)
            self.plan.transports.update((family, name) for family in possible)
        self.plan.layers.add(name)
        view = View(name, path.generation)
        return view if name == "ethernet" else OptionalValue(predicate("valid", name), view)

    def attribute(self, node, receiver, path):
        name = node.attr
        if receiver is _PACKET:
            if name == "ingress":
                return Expr("ingress", (), Port, PORTS, 9)
            if name in LAYERS and name != "vlan2":
                return self.layer(name, path)
            binding = protocols(self.source.env).get(name)
            if binding:
                if (
                    self.plan.protocols.get(name, binding) != binding
                    or self.plan.ethertypes.get(binding[0], name) != name
                ):
                    self.fail(node, "Ambiguous custom protocol binding", "E301")
                self.plan.protocols[name] = binding
                return self.layer(name, path)
            if name == "vlans":
                self.plan.layers.update(("vlan", "vlan2"))
                return Stack(path.generation)
            if name in ("insert_after", "remove"):
                return Method(_PACKET, name)
            self.fail(node, f"Unsupported packet layer {name}", "E301")
        if isinstance(receiver, View):
            layer = receiver.layer
            spec = self.plan.layouts[layer].layout.get(name)
            if not spec:
                self.fail(node, f"Unknown field {layer}.{name}")
            if path.tag_edit is not None:
                fields = path.tag_edit.fields
                if layer == "ethernet" and name == "ethertype":
                    if fields is not None:
                        return literal(0x8100)
                    layer = "vlan"
                elif layer == "vlan" and fields is not None:
                    if name != "ethertype":
                        return fields[("priority", "dei", "vid").index(name)]
                    layer = "ethernet"
            return path.edits.get(
                (layer, name),
                Expr("field", (layer, name), spec.kind, unsigned(spec.bits), spec.bits),
            )
        if isinstance(receiver, (Map, Counter)):
            if isinstance(receiver, Counter) and name != "count":
                self.fail(node, "Counter reads are management operations")
            method = Counter.count if isinstance(receiver, Counter) else Map.get
            if (
                type(receiver) not in (Map, PrefixMap, Counter)
                or name != method.__name__
                or inspect.getattr_static(receiver, name, None) is not method
            ):
                self.fail(node, f"Unsupported resource method {name}")
            self.capture_attribute(node, receiver, method)
            return Method(receiver, method)
        if isinstance(receiver, Record) and name in receiver.members:
            return receiver.members[name]
        if isinstance(receiver, type) and issubclass(receiver, IntEnum):
            if name in receiver.__members__:
                return self.constant(receiver.__members__[name])
        if name.startswith("_") or isinstance(receiver, (Expr, Finish, Stack, Tag, Method, type)):
            self.fail(node, f"Unsupported attribute {name}")
        if isinstance(receiver, ModuleType):
            base = receiver
            value = vars(receiver).get(name, _MISSING)
        else:
            kind = receiver.kind if isinstance(receiver, Record) else type(receiver)
            if kind.__getattribute__ is not object.__getattribute__:
                self.fail(node, "Dynamic attribute resolution is unsupported")
            base = kind if isinstance(receiver, Record) else receiver
            value = inspect.getattr_static(base, name, _MISSING)
            if (
                isinstance(value, FunctionType)
                and inspect.getattr_static(kind, name, None) is value
            ):
                self.capture_attribute(node, base, value)
                return Method(receiver, value)
            if hasattr(type(value), "__get__"):
                self.fail(node, "Dynamic descriptors are unsupported")
        if value is _MISSING:
            self.fail(node, f"Unsupported attribute {name}")
        self.capture_attribute(node, base, value)
        return self.constant(value, node)

    def capture_attribute(self, node, base, value):
        name = node.attr
        self.captures[id(base), name] = Binding(
            name, self.source.span(node), value, lambda: inspect.getattr_static(base, name)
        )

    def count(self, node, counter, index, path):
        name = self.resource_name(node, counter)
        if counter.size > 2**31 - 1 or counter._counts:
            self.fail(
                node, "Target counters require a supported size and zero initialization", "E301"
            )
        self.plan.counters.setdefault(name, (counter.size, self.source.span(node)))
        index = self.required(index, node, path)
        bounds = path.facts.bounds(index) if isinstance(index, Expr) else type(index).__name__
        expected = Interval(0, counter.size - 1)
        if not isinstance(index, Expr) or index.kind not in NUMERIC or not bounds.within(expected):
            self.fail(node, f"Expected counter index {expected}, inferred {bounds}", "E102")
        path.ops.append(Count(self.source.span(node), "p4py_" + name, index))

    def make_tag(self, node, path):
        names = ("priority", "dei", "vid")
        if node.args or not any(kw.arg == "vid" for kw in node.keywords):
            self.fail(node, "Use VLAN(vid=number)")
        outcomes = [(path, {"priority": literal(0), "dei": literal(0)})]
        for kw in node.keywords:
            if kw.arg not in names:
                self.fail(kw, "Unsupported VLAN parameter")
            following = []
            for current, fields in outcomes:
                for end, value in self.evaluate(kw.value, current):
                    expected = unsigned(VLAN.layout[kw.arg].bits)
                    value = self.required(value, kw.value, end)
                    bounds = (
                        end.facts.bounds(value) if isinstance(value, Expr) else type(value).__name__
                    )
                    if (
                        not isinstance(value, Expr)
                        or value.kind not in NUMERIC
                        or not bounds.within(expected)
                    ):
                        self.fail(
                            kw, f"Expected VLAN {kw.arg} in {expected}, inferred {bounds}", "E102"
                        )
                    following.append((end, {**fields, kw.arg: value}))
            outcomes = following
        return [(p, Tag(tuple(fields[n] for n in names))) for p, fields in outcomes]

    def structural_edit(self, node, method, args, path):
        present = predicate("valid", "vlan")
        if path.generation:
            self.fail(node, "Only one structural edit per path is supported", "E301")
        if (
            method == "insert_after"
            and len(args) == 2
            and args[0] is Ethernet
            and isinstance(args[1], Tag)
        ):
            if path.facts.truth.get(present) is not False:
                self.fail(
                    node,
                    "VLAN insertion requires an untagged frame",
                    "E201",
                    "Return early if packet.vlan is not None.",
                )
            fields = args[1].fields
        elif method == "remove" and len(args) == 1:
            tag = self.required(args[0], node, path)
            if not isinstance(tag, View) or tag.layer != "vlan":
                self.fail(node, "Only the outer VLAN can be removed", "E301")
            fields = None
        else:
            self.fail(node, "Unsupported structural packet edit", "E301")
        # Delay physical writes until send so saved scalars, optional checks and
        # partially evaluated expressions still refer to the original headers.
        path.tag_edit = TagEdit(self.source.span(node), fields)
        path.generation += 1

    def call(self, node, target, args, path) -> Outcomes:
        span = self.source.span(node)
        if target is range:
            if not all(
                isinstance(v, Expr) and v.op == "constant" and v.kind in NUMERIC for v in args
            ):
                self.fail(node, "range requires compile-time integer arguments")
            try:
                values = range(*(v.args[0] for v in args))
            except (ValueError, TypeError) as exc:
                self.fail(node, f"Invalid range: {exc}")
            self.check_length(values, node)
            return [(path, values)]
        if (is_unsigned_type(target) or target is Port) and len(args) == 1:
            value = self.required(args[0], node, path)
            bits = 9 if target is Port else target.bits
            expected = PORTS if target is Port else unsigned(bits)
            bounds = path.facts.bounds(value) if isinstance(value, Expr) else type(value).__name__
            if (
                not isinstance(value, Expr)
                or value.kind not in NUMERIC
                or not bounds.within(expected)
            ):
                self.fail(node, f"Expected {target.__name__} {expected}, inferred {bounds}", "E102")
            return [(path, Expr("cast", (value,), target, bounds, bits))]
        if target is drop and not args:
            return [(path, Finish(span, None))]
        if target is send and len(args) == 1:
            port = self.required(args[0], node, path)
            inferred = path.facts.bounds(port) if isinstance(port, Expr) else type(port).__name__
            if not isinstance(port, Expr) or port.kind not in NUMERIC or not inferred.within(PORTS):
                self.fail(node, f"Expected integer port {PORTS}, inferred {inferred}", "E102")
            return [(path, Finish(span, port))]
        if isinstance(target, Method):
            if target.receiver is _PACKET:
                self.structural_edit(node, target.function, args, path)
                return [(path, None)]
            if target.function is Counter.count and len(args) == 1:
                self.count(node, target.receiver, args[0], path)
                return [(path, None)]
            if target.function is Map.get and len(args) == 1:
                return [(path, self.lookup(node, target.receiver, args[0], path))]
            args = [target.receiver, *args]
            target = target.function
        if not isinstance(target, (FunctionType, MethodType)) or target in (send, drop):
            self.fail(node, "Unsupported call or arguments")
        try:
            helper = resolve(target)
        except Error as exc:
            self.fail(node, exc.message)
        if any(
            (src.file, src.node.name, src.node.lineno)
            == (helper.file, helper.node.name, helper.node.lineno)
            for src in self.stack
        ):
            chain = " -> ".join(src.node.name for src in [*self.stack, helper])
            raise Error("E101", f"Recursive call: {chain}", span)
        if len(self.stack) >= 32:
            self.fail(node, "Call depth exceeds 32", "E301")
        if helper.receiver is not None:
            args = [helper.receiver, *args]
        params = helper.node.args.args
        if len(params) != len(args):
            self.fail(node, f"{helper.node.name} expects {len(params)} positional arguments")
        names = {p.arg: arg for p, arg in zip(params, args, strict=True)}
        self.capture_code(helper)
        self.stack.append(helper)
        self.source = helper
        try:
            exits = self.block(helper.node.body, [replace(path, names=names)])
        finally:
            self.stack.pop()
            self.source = self.stack[-1]
        return [
            (
                replace(p, names=path.names.copy(), result=_PENDING),
                None if p.result is _PENDING else p.result,
            )
            for p in exits
        ]


def analyze(callback) -> Plan:
    return Analyzer(resolve(callback)).analyze()
