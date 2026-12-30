"""Typed, bounded packet operations. Values here have no executable Python code."""

from __future__ import annotations

from dataclasses import dataclass, field

from .diagnostics import Span
from .headers import ETHERTYPES, LAYERS


@dataclass(frozen=True)
class Interval:
    low: int
    high: int

    def __str__(self):
        return f"[{self.low}, {self.high}]"

    def within(self, other: Interval) -> bool:
        return other.low <= self.low <= self.high <= other.high


class ExpressionLimit(ValueError):
    """An expression cannot be expanded safely on the target."""


@dataclass(frozen=True)
class Expr:
    op: str
    args: tuple
    kind: type
    bounds: Interval
    width: int
    nodes: int = field(init=False, compare=False, repr=False)
    depth: int = field(init=False, compare=False, repr=False)

    def __post_init__(self):
        # Count uses, including shared subexpressions. A small unrolled loop
        # can otherwise produce an exponentially large string of P4 operands.
        operands = self.args
        if self.op == "one_of":
            value, choices = self.args
            operands = (value,) * len(choices) + choices
        children = [v for v in operands if isinstance(v, Expr)]
        nodes = 1 + sum(child.nodes for child in children)
        depth = 1 + max((child.depth for child in children), default=0)
        if nodes > 4096 or depth > 128:
            raise ExpressionLimit("Expression exceeds 4096 nodes or 128 levels after expansion")
        object.__setattr__(self, "nodes", nodes)
        object.__setattr__(self, "depth", depth)


@dataclass(frozen=True)
class Finish:
    span: Span
    port: Expr | None
    edits: tuple[tuple[str, str, Expr], ...] = ()
    tag_edit: TagEdit | None = None


@dataclass(frozen=True)
class Save:
    span: Span
    target: Expr
    value: Expr


@dataclass
class Branch:
    span: Span
    test: Expr
    yes: list[Operation] = field(default_factory=list)
    no: list[Operation] = field(default_factory=list)


@dataclass(frozen=True)
class Parameter:
    name: str
    kind: type
    bits: int


@dataclass(frozen=True)
class Table:
    name: str
    symbol: str
    match: str
    capacity: int
    key: Parameter
    parameters: tuple[Parameter, ...]
    span: Span

    @property
    def action(self) -> str:
        return "hit_" + self.symbol


@dataclass(frozen=True)
class Lookup:
    span: Span
    table: Table
    key: Expr


@dataclass(frozen=True)
class Count:
    span: Span
    symbol: str
    index: Expr


@dataclass(frozen=True)
class TagEdit:
    span: Span
    # None removes the outer tag. Otherwise insert (priority, DEI, VID).
    fields: tuple[Expr, Expr, Expr] | None


Operation = Finish | Branch | Lookup | Save | Count | TagEdit


@dataclass
class Plan:
    origin: Span
    operations: list[Operation] = field(default_factory=list)
    tables: dict[str, Table] = field(default_factory=dict)
    counters: dict[str, tuple[int, Span]] = field(default_factory=dict)
    layers: set[str] = field(default_factory=lambda: {"ethernet"})
    transports: set[tuple[str, str]] = field(default_factory=set)
    updates: set[str] = field(default_factory=set)
    temporaries: list[Expr] = field(default_factory=list)
    protocols: dict[str, tuple[int, type]] = field(default_factory=dict)

    @property
    def layouts(self):
        return {**LAYERS, **{name: cls for name, (_, cls) in self.protocols.items()}}

    @property
    def ethertypes(self):
        return {**ETHERTYPES, **{key: name for name, (key, _) in self.protocols.items()}}


def checksum_updates(edits):
    required = set()
    for layer, name, _ in edits:
        if layer == "ipv4":
            required.add("ipv4")
            if name in ("src", "dst"):
                required.add("tcp")
        if layer == "tcp":
            required.add("tcp")
    return required
