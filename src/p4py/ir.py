"""Typed, bounded packet operations. Values here have no executable Python code."""
from __future__ import annotations

from dataclasses import dataclass, field

from .diagnostics import Span


@dataclass(frozen=True)
class Interval:
    low: int
    high: int

    def __str__(self):
        return f"[{self.low}, {self.high}]"

    def within(self, other: Interval) -> bool:
        return other.low <= self.low <= self.high <= other.high


@dataclass(frozen=True)
class Expr:
    op: str
    args: tuple
    kind: type
    bounds: Interval
    width: int


@dataclass(frozen=True)
class Finish:
    span: Span
    port: Expr | None
    edits: tuple[tuple[str, str, Expr], ...] = ()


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


@dataclass(frozen=True)
class Lookup:
    span: Span
    table: Table
    key: Expr


Operation = Finish | Branch | Lookup | Save


@dataclass
class Plan:
    origin: Span
    operations: list[Operation] = field(default_factory=list)
    tables: dict[str, Table] = field(default_factory=dict)
    layers: set[str] = field(default_factory=lambda: {"ethernet"})
    updates: set[str] = field(default_factory=set)
    temporaries: list[Expr] = field(default_factory=list)
