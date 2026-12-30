"""Interval calculations for mathematical integer expressions."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address

from .control import WIDTHS
from .ir import Expr, Interval
from .resources import MAC
from .values import MAX_PORT, Port
from .widths import UNSIGNED_TYPES

PORTS = Interval(0, MAX_PORT)
BOOL = Interval(0, 1)
NUMERIC = (int, Port, *UNSIGNED_TYPES)
SCALARS = (*NUMERIC, bool, MAC, IPv4Address, IPv6Address)
INVERSE = {"==": "!=", "!=": "==", "<": ">=", "<=": ">", ">": "<=", ">=": "<"}
REVERSE = {"==": "==", "!=": "!=", "<": ">", "<=": ">=", ">": "<", ">=": "<="}


def unsigned(bits: int) -> Interval:
    return Interval(0, (1 << bits) - 1)


def literal(value) -> Expr:
    number = int(value)
    width = WIDTHS.get(type(value), max(1, number.bit_length()))
    return Expr("constant", (number,), type(value), Interval(number, number), width)


def predicate(op: str, *args) -> Expr:
    return Expr(op, args, bool, BOOL, 1)


def refine(bounds: Interval, op: str, other: Interval) -> Interval | None:
    """Restrict one operand given a true comparison, including endpoint exclusions."""
    lo, hi = bounds.low, bounds.high
    if op == "==":
        lo, hi = max(lo, other.low), min(hi, other.high)
    elif op == "!=" and other.low == other.high:
        lo += int(lo == other.low)
        hi -= int(hi == other.high)
    elif op in (">", ">="):
        lo = max(lo, other.low + (op == ">"))
    elif op in ("<", "<="):
        hi = min(hi, other.high - (op == "<"))
    return Interval(lo, hi) if lo <= hi else None


@dataclass
class Facts:
    """Immutable expressions can be used as keys even across aliased locals."""

    ranges: dict[Expr, Interval] = field(default_factory=dict)
    truth: dict[Expr, bool] = field(default_factory=dict)

    def copy(self) -> Facts:
        return Facts(self.ranges.copy(), self.truth.copy())

    def bounds(self, value: Expr) -> Interval:
        return self.ranges.get(value, value.bounds)

    def assume(self, test: Expr, truth: bool) -> bool:
        """Narrow a path, returning False when no value can reach it."""
        if test.op == "not":
            return self.assume(test.args[0], not truth)
        if test in self.truth:
            return self.truth[test] == truth
        self.truth[test] = truth
        if test.op == "constant":
            return bool(test.args[0]) == truth
        if test.op not in INVERSE:
            return True
        left, right = test.args
        if left == right:
            return (test.op in ("==", "<=", ">=")) == truth
        op = test.op if truth else INVERSE[test.op]
        a, b = self.bounds(left), self.bounds(right)
        x, y = refine(a, op, b), refine(b, REVERSE[op], a)
        if x is None or y is None:
            return False
        self.ranges[left], self.ranges[right] = x, y
        return True
