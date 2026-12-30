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


@dataclass
class Branch:
    span: Span
    test: Expr
    yes: list[Operation] = field(default_factory=list)
    no: list[Operation] = field(default_factory=list)


Operation = Finish | Branch


@dataclass
class Plan:
    origin: Span
    operations: list[Operation] = field(default_factory=list)
