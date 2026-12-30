"""Path-sensitive type checking, static call resolution and typed packet operations.

Expressions yield (path, value) pairs. Inlining a helper with early returns can
split the caller's path. Python objects never execute during packet analysis.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field, replace
import inspect
from types import FunctionType, MethodType, ModuleType
from typing import NoReturn

from .control import describe
from .diagnostics import Error, Span
from .headers import LAYERS
from .ir import Branch, Expr, Finish, Interval, Lookup, Operation, Plan, Save
from .ranges import NUMERIC, PORTS, SCALARS, Facts, literal, predicate, unsigned
from .resources import Map, record_fields
from .source import Binding, Source, resolve
from .values import Port, drop, send

_PACKET = object()
_PENDING = object()
_MISSING = object()
_COMPARISONS = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=",
                ast.Gt: ">", ast.GtE: ">="}


@dataclass(frozen=True)
class View:
    layer: str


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

    def fork(self, ops: list[Operation]) -> Path:
        return replace(self, ops=ops, names=self.names.copy(), facts=self.facts.copy(),
                       edits=self.edits.copy())


Outcomes = list[tuple[Path, object]]


class Analyzer:
    def __init__(self, source: Source):
        self.source = source
        self.stack = [source]
        self.plan = Plan(source.span(source.node))
        self.bindings = {}
        self.captures = {}
        self.budget = 4096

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
        path = Path(self.plan.operations, {p.arg: arg for p, arg in zip(params, args)})
        for end in self.block(func.body, [path]):
            if not isinstance(end.result, Finish):
                self.fail(func, "Callback can fall through without a decision", "E002",
                          "Return send(port) or drop() on every path.")
            edits = ()
            if end.result.port is not None:
                edits = tuple((layer, name, expr) for (layer, name), expr in end.edits.items())
                self.plan.updates.update(layer for layer, _, _ in edits if layer == "ipv4")
            end.ops.append(replace(end.result, edits=edits))
        return self.plan

    def block(self, statements: list[ast.stmt], paths: list[Path]) -> list[Path]:
        for statement in statements:
            next_paths = []
            for path in paths:
                if path.result is _PENDING:
                    next_paths.extend(self.statement(statement, path))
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
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            outcomes = self.evaluate(node.value, path)
            for target in targets:
                outcomes = [(assigned, value) for p, value in outcomes
                            for assigned in self.assign(target, value, p)]
            return [end for end, _ in outcomes]
        if isinstance(node, ast.AugAssign):
            paths = []
            for first, old in self.evaluate(node.target, path):
                for end, other in self.evaluate(node.value, first):
                    value = self.binary(node, old, other, end)
                    paths.extend(self.assign(node.target, value, end))
            return paths
        if isinstance(node, ast.Pass):
            return [path]
        if isinstance(node, ast.Expr):
            if (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
                    and node is self.source.node.body[0]):
                return [path]
            if isinstance(node.value, ast.Call):
                outcomes = self.evaluate(node.value, path)
                if any(isinstance(v, Finish) for _, v in outcomes):
                    self.fail(node, "A decision must be returned", "E002")
                return [end for end, _ in outcomes]
        self.fail(node, f"Unsupported statement {type(node).__name__}")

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
        spec = LAYERS[layer].layout.get(name)
        if not spec or not spec.writable:
            self.fail(node, f"Cannot edit {layer}.{name} on this target", "E301")
        value = self.required(value, node, path)
        expected = unsigned(spec.bits)
        if not isinstance(value, Expr) or value.kind is not spec.kind:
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
            test = self.required(test, node, end)
            if not isinstance(test, Expr):
                self.fail(node, "Expected a boolean or numeric condition")
            if test.kind in NUMERIC:
                self.unsigned_operand(test, node, end)
                test = predicate("!=", test, literal(0))
            if test.kind is not bool:
                self.fail(node, "Expected a boolean condition")
            branch = Branch(self.source.span(node), test)
            positive, negative = end.fork(branch.yes), end.fork(branch.no)
            can_true = positive.facts.assume(test, True)
            can_false = negative.facts.assume(test, False)
            if can_true and can_false:
                end.ops.append(branch)
            else:
                positive.ops = negative.ops = end.ops
            if can_true:
                yes.append(positive)
            if can_false:
                no.append(negative)
        return yes, no

    def required(self, value, node: ast.AST, path: Path):
        if not isinstance(value, OptionalValue):
            return value
        if not path.facts.truth.get(value.condition):
            if isinstance(value.value, View):
                name = value.value.layer
                label = {"ipv4": "IPv4", "ipv6": "IPv6"}.get(name, name.upper())
                hint = f"Return early when packet.{name} is None."
            else:
                label = "Lookup result"
                hint = "Return early when the lookup result is None."
            self.fail(node, f"{label} may be absent", "E201", hint)
        return value.value

    def lookup(self, node: ast.Call, resource: Map, key, path: Path):
        span = self.source.span(node)
        name = next((n for n, v in self.source.env.items() if v is resource), None)
        if name is None or (name in self.bindings and self.bindings[name] is not resource):
            self.fail(node, "Expected an unambiguous module binding for the map", "E301")
        if name in path.applied:
            self.fail(node, "This target only supports one lookup per table per path", "E301")
        path.applied |= {name}
        self.bindings[name] = resource
        table = self.plan.tables.setdefault(name, describe(name, resource, span))
        key = self.required(key, node, path)
        if not isinstance(key, Expr) or key.kind is not table.key.kind:
            self.fail(node, f"Expected a {table.key.kind.__name__} map key", "E102")
        path.ops.append(Lookup(span, table, key))
        parameters = {}
        for param in table.parameters:
            bounds = PORTS if param.kind is Port else unsigned(param.bits)
            parameters[param.name] = Expr("parameter", (table.symbol, param.name),
                                          param.kind, bounds, param.bits)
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
            return [(path, literal(value) if type(value) in SCALARS else value)]
        if isinstance(node, ast.Constant):
            if type(node.value) in (int, bool):
                return [(path, literal(node.value))]
            if node.value is None:
                return [(path, None)]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            results = []
            for end, operand in self.evaluate(node.operand, path):
                if not isinstance(operand, Expr) or operand.op != "constant" or operand.kind is not int:
                    self.fail(node, "Unary minus requires an integer constant")
                results.append((end, literal(-operand.args[0])))
            return results
        if isinstance(node, ast.Attribute):
            return [(p, self.attribute(node, self.required(obj, node, p), p))
                    for p, obj in self.evaluate(node.value, path)]
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            return [(end, self.compare(node, left, right, end))
                    for first, left in self.evaluate(node.left, path)
                    for end, right in self.evaluate(node.comparators[0], first)]
        if isinstance(node, ast.BinOp):
            return [(end, self.binary(node, left, right, end))
                    for first, left in self.evaluate(node.left, path)
                    for end, right in self.evaluate(node.right, first)]
        if isinstance(node, ast.Call):
            if node.keywords:
                self.fail(node, "Expected positional arguments")
            results = []
            for current, target in self.evaluate(node.func, path):
                args = [(current, [])]
                for arg in node.args:
                    args = [(end, [*values, value]) for p, values in args
                            for end, value in self.evaluate(arg, p)]
                for end, values in args:
                    results.extend(self.call(node, target, values, end))
            return results
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            yes, no = self.split(node, path)
            return [(p, literal(True)) for p in yes] + [(p, literal(False)) for p in no]
        if isinstance(node, ast.IfExp):
            yes, no = self.split(node.test, path)
            return ([pair for p in yes for pair in self.evaluate(node.body, p)] +
                    [pair for p in no for pair in self.evaluate(node.orelse, p)])
        self.fail(node, f"Unsupported expression {type(node).__name__}")

    def unsigned_operand(self, value, node, path):
        bounds = path.facts.bounds(value)
        if value.op != "constant" and bounds.low < 0:
            self.fail(node, f"Expected an unsigned expression, inferred {bounds}", "E102",
                      "Guard the operands before subtracting.")

    def compare(self, node, left, right, path):
        operator = node.ops[0]
        if isinstance(operator, (ast.Is, ast.IsNot)) and (left is None or right is None):
            optional = right if left is None else left
            if not isinstance(optional, OptionalValue):
                self.fail(node, "Only optional values may be checked for None")
            cond = optional.condition
            return predicate("not", cond) if isinstance(operator, ast.Is) else cond
        left, right = self.required(left, node, path), self.required(right, node, path)
        op = _COMPARISONS.get(type(operator))
        if op and isinstance(left, Expr) and isinstance(right, Expr):
            self.unsigned_operand(left, node, path)
            self.unsigned_operand(right, node, path)
            if left.kind is not right.kind and not (left.kind in NUMERIC and right.kind in NUMERIC):
                self.fail(node, "Comparison requires compatible operands", "E102")
            if left.kind not in NUMERIC and op not in ("==", "!="):
                self.fail(node, "Comparison requires integer operands")
            return predicate(op, left, right)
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

    def attribute(self, node, receiver, path):
        name = node.attr
        if receiver is _PACKET:
            if name == "ingress":
                return Expr("ingress", (), Port, PORTS, 9)
            if name in LAYERS:
                self.plan.layers.add(name)
                view = View(name)
                return view if name == "ethernet" else OptionalValue(predicate("valid", name), view)
            self.fail(node, f"Unsupported packet layer {name}", "E301")
        if isinstance(receiver, View):
            layer = receiver.layer
            spec = LAYERS[layer].layout.get(name)
            if not spec:
                self.fail(node, f"Unknown field {layer}.{name}")
            return path.edits.get((layer, name),
                                  Expr("field", (layer, name), spec.kind, unsigned(spec.bits), spec.bits))
        if isinstance(receiver, Map) and name == "get":
            return Method(receiver, Map.get)
        if isinstance(receiver, Record) and name in receiver.members:
            return receiver.members[name]
        if name.startswith("_") or isinstance(receiver, (Expr, Finish, type)):
            self.fail(node, f"Unsupported attribute {name}")
        if isinstance(receiver, ModuleType):
            value = vars(receiver).get(name, _MISSING)
        else:
            kind = receiver.kind if isinstance(receiver, Record) else type(receiver)
            if kind.__getattribute__ is not object.__getattribute__:
                self.fail(node, "Dynamic attribute resolution is unsupported")
            base = kind if isinstance(receiver, Record) else receiver
            value = inspect.getattr_static(base, name, _MISSING)
            if isinstance(value, FunctionType) and inspect.getattr_static(kind, name, None) is value:
                return Method(receiver, value)
            if hasattr(type(value), "__get__"):
                self.fail(node, "Dynamic descriptors are unsupported")
        if value is _MISSING:
            self.fail(node, f"Unsupported attribute {name}")
        self.captures[id(receiver), name] = Binding(
            name, self.source.span(node), value, lambda: inspect.getattr_static(receiver, name)
        )
        return literal(value) if type(value) in SCALARS else value

    def call(self, node, target, args, path) -> Outcomes:
        span = self.source.span(node)
        if target is drop and not args:
            return [(path, Finish(span, None))]
        if target is send and len(args) == 1:
            port = self.required(args[0], node, path)
            inferred = path.facts.bounds(port) if isinstance(port, Expr) else type(port).__name__
            if (not isinstance(port, Expr) or port.kind not in NUMERIC or not inferred.within(PORTS)):
                self.fail(node, f"Expected integer port {PORTS}, inferred {inferred}", "E102")
            return [(path, Finish(span, port))]
        if isinstance(target, Method):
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
        if any((src.file, src.node.name, src.node.lineno) ==
               (helper.file, helper.node.name, helper.node.lineno) for src in self.stack):
            chain = " -> ".join(src.node.name for src in [*self.stack, helper])
            raise Error("E101", f"Recursive call: {chain}", span)
        if len(self.stack) >= 32:
            self.fail(node, "Call depth exceeds 32", "E301")
        if helper.receiver is not None:
            args = [helper.receiver, *args]
        params = helper.node.args.args
        if len(params) != len(args):
            self.fail(node, f"{helper.node.name} expects {len(params)} positional arguments")
        names = {p.arg: arg for p, arg in zip(params, args)}
        self.stack.append(helper)
        self.source = helper
        try:
            exits = self.block(helper.node.body, [replace(path, names=names)])
        finally:
            self.stack.pop()
            self.source = self.stack[-1]
        return [(replace(p, names=path.names.copy(), result=_PENDING),
                 None if p.result is _PENDING else p.result) for p in exits]


def analyze(callback) -> Plan:
    return Analyzer(resolve(callback)).analyze()
