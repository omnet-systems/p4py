"""Hardware addresses and fixed-capacity tables read by packet callbacks."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import partial
import re
from typing import Generic, TypeVar

from .values import Port

K = TypeVar("K")
V = TypeVar("V")

# Original resource -> session copy while packets are processed, otherwise None.
_copies: ContextVar[dict | None] = ContextVar("resource_copies", default=None)


@dataclass(frozen=True, init=False, repr=False)
class MAC:
    """An immutable 48-bit address, deliberately not interchangeable with an integer."""

    _octets: bytes

    def __init__(self, text: str):
        if not isinstance(text, str):
            raise TypeError("a MAC address must be a string")
        if not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", text):
            raise ValueError(f"expected six colon-separated hex octets, got {text!r}")
        object.__setattr__(self, "_octets", bytes.fromhex(text.replace(":", "")))

    @classmethod
    def from_bytes(cls, data: bytes) -> MAC:
        if not isinstance(data, bytes):
            raise TypeError("MAC data must be bytes")
        if len(data) != 6:
            raise ValueError(f"a MAC address has 6 bytes, got {len(data)}")
        return cls(data.hex(":"))

    def __bytes__(self) -> bytes:
        return self._octets

    def __int__(self) -> int:
        return int.from_bytes(self._octets, "big")

    def __str__(self) -> str:
        return self._octets.hex(":")

    def __repr__(self) -> str:
        return f"MAC({str(self)!r})"


def _mac(value: MAC) -> MAC:
    if type(value) is not MAC:
        raise TypeError(f"expected a MAC, got {type(value).__name__}")
    return value


# Each supported type maps to a function returning a validated, immutable snapshot.
_SNAPSHOTS = {MAC: _mac, Port: Port}


class Map(Generic[K, V]):
    """An exact-match table constructed with Map[K, V](capacity=n)."""

    def __class_getitem__(cls, parameters):
        if not isinstance(parameters, tuple) or len(parameters) != 2:
            raise TypeError("Map needs a key type and a value type, as in Map[MAC, Port]")
        for kind in parameters:
            if not isinstance(kind, type) or kind not in _SNAPSHOTS:
                raise TypeError(f"Map supports MAC and Port, got {kind!r}")
        return partial(cls, _types=parameters)

    def __init__(self, *, capacity: int, _types: tuple[type, type] | None = None):
        if _types is None:
            raise TypeError("Map needs types, as in Map[MAC, Port](capacity=1024)")
        if not isinstance(capacity, int) or isinstance(capacity, bool):
            raise TypeError("capacity must be an integer")
        if capacity <= 0:
            raise ValueError(f"capacity must be positive, got {capacity}")
        self._key_type, self._value_type = _types
        self._capacity = capacity
        self._entries: dict[K, V] = {}

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def key_type(self) -> type[K]:
        return self._key_type

    @property
    def value_type(self) -> type[V]:
        return self._value_type

    def _current(self) -> Map[K, V]:
        copies = _copies.get()
        return self if copies is None else copies.get(self, self)

    def get(self, key: K) -> V | None:
        return self._current()._entries.get(_SNAPSHOTS[self._key_type](key))

    def __setitem__(self, key: K, value: V) -> None:
        if _copies.get() is not None:
            raise TypeError("a Map is read-only while packets are processed")
        key = _SNAPSHOTS[self._key_type](key)
        value = _SNAPSHOTS[self._value_type](value)
        if key not in self._entries and len(self._entries) >= self._capacity:
            raise ValueError(f"Map is full (capacity {self._capacity})")
        self._entries[key] = value

    def __len__(self) -> int:
        return len(self._current()._entries)

    def items(self) -> tuple[tuple[K, V], ...]:
        """Return a snapshot of the entries in insertion order."""
        return tuple(self._current()._entries.items())

    def clone(self) -> Map[K, V]:
        """Return an independent table with the same types, capacity and entries."""
        copy = type(self)(capacity=self._capacity, _types=(self._key_type, self._value_type))
        copy._entries = dict(self._current()._entries)
        return copy


@contextmanager
def activate(copies: dict):
    """Redirect reads of each original resource to its copy and forbid Map assignment."""
    token = _copies.set(dict(copies))
    try:
        yield
    finally:
        _copies.reset(token)
