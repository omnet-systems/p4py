"""Hardware addresses, fixed-capacity tables and counters used by packet callbacks."""

from __future__ import annotations

import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, fields
from enum import IntEnum
from functools import partial
from ipaddress import IPv4Address, IPv4Network, IPv6Address
from types import MemberDescriptorType
from typing import Generic, TypeVar, get_type_hints
from weakref import WeakKeyDictionary

from .values import Port
from .widths import UNSIGNED_TYPES, is_unsigned_type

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


def _port(value: int) -> Port:
    if issubclass(type(value), int) and type(value) is not bool:
        value = int.__index__(value)  # Drop subclasses so their methods are never called.
    return Port(value)


def _ipv4(value: IPv4Address) -> IPv4Address:
    if type(value) is not IPv4Address:
        raise TypeError(f"expected an IPv4Address, got {type(value).__name__}")
    return IPv4Address(int(value))


def _ipv6(value: IPv6Address) -> IPv6Address:
    if type(value) is not IPv6Address:
        raise TypeError(f"expected an IPv6Address, got {type(value).__name__}")
    if value.scope_id is not None:
        raise ValueError("an IPv6 scope identifier has no 128-bit encoding")
    return IPv6Address(int(value))


# Each scalar type maps to a function returning a validated, immutable snapshot.
_SNAPSHOTS = {MAC: _mac, Port: _port, IPv4Address: _ipv4, IPv6Address: _ipv6}
_SNAPSHOTS.update({kind: kind for kind in UNSIGNED_TYPES})
_SCALARS = "MAC, Port, u1..u128, IPv4Address or IPv6Address"

# Annotations are resolved once, while the defining module can still be imported.
_records: WeakKeyDictionary[type, tuple[tuple[str, type], ...]] = WeakKeyDictionary()


def _is_scalar(kind) -> bool:
    return isinstance(kind, type) and kind in _SNAPSHOTS


def record_fields(kind: type) -> tuple[tuple[str, type], ...]:
    """Return a record's field names and types in declaration order, or () for a scalar."""
    if _is_scalar(kind):
        return ()
    if type(kind) is not type or "__dataclass_fields__" not in vars(kind):
        raise TypeError(f"expected {_SCALARS}, or a dataclass of them, got {kind!r}")
    if kind not in _records:
        _records[kind] = _inspect_record(kind)
    return _records[kind]


def _inspect_record(kind: type) -> tuple[tuple[str, type], ...]:
    name = kind.__name__
    try:
        hints = get_type_hints(kind, include_extras=True)
    except Exception as exc:
        raise TypeError(f"{name}: cannot resolve field annotations: {exc}") from None
    result = tuple((field.name, hints[field.name]) for field in fields(kind))
    if not result:
        raise TypeError(f"{name}: a record needs at least one field")
    for field_name, field_type in result:
        if not _is_scalar(field_type):
            raise TypeError(f"{name}.{field_name}: expected {_SCALARS}, got {field_type!r}")
        # A field must be plain storage, as other descriptors would run code on access.
        attribute = next(
            (vars(base)[field_name] for base in kind.__mro__ if field_name in vars(base)), None
        )
        if type(attribute) is not MemberDescriptorType and any(
            hasattr(type(attribute), hook) for hook in ("__get__", "__set__", "__delete__")
        ):
            raise TypeError(f"{name}.{field_name}: descriptor fields are unsupported")
    if hasattr(kind, "__del__"):
        raise TypeError(f"{name}: records with __del__ are unsupported")
    object.__new__(kind)  # Raises TypeError for subclasses of built-in containers and scalars.
    return result


def _snapshot(kind: type, value):
    """Validate and copy a value without running constructors or methods of a record."""
    if kind in _SNAPSHOTS:
        return _SNAPSHOTS[kind](value)
    if type(value) is not kind:
        raise TypeError(f"expected a {kind.__name__}, got {type(value).__name__}")
    result = object.__new__(kind)
    for name, field_type in record_fields(kind):
        try:
            item = _SNAPSHOTS[field_type](object.__getattribute__(value, name))
        except AttributeError:
            raise TypeError(f"{kind.__name__}.{name} is not set") from None
        except (TypeError, ValueError) as exc:
            raise type(exc)(f"{kind.__name__}.{name}: {exc}") from None
        object.__setattr__(result, name, item)
    return result


class Map(Generic[K, V]):
    """An exact-match table constructed with Map[K, V](capacity=n)."""

    def __class_getitem__(cls, parameters):
        if not isinstance(parameters, tuple) or len(parameters) != 2:
            raise TypeError(f"{cls.__name__} needs a key type and a value type")
        key_type, value_type = parameters
        cls._check_key_type(key_type)
        record_fields(value_type)
        return partial(cls, _types=parameters)

    @classmethod
    def _check_key_type(cls, kind) -> None:
        if not _is_scalar(kind):
            raise TypeError(f"{cls.__name__} keys must be {_SCALARS}, got {kind!r}")

    def __init__(self, *, capacity: int, _types: tuple[type, type] | None = None):
        if _types is None:
            name = type(self).__name__
            raise TypeError(f"{name} needs types, as in {name}[IPv4Address, Port](capacity=1024)")
        if not isinstance(capacity, int) or isinstance(capacity, bool):
            raise TypeError("capacity must be an integer")
        if capacity <= 0:
            raise ValueError(f"capacity must be positive, got {capacity}")
        self._key_type, self._value_type = _types
        self._capacity = capacity
        self._entries: dict = {}  # Encoded key -> private value, copied whenever it is read.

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

    def _encode_key(self, key):
        """Validate an inserted key and return its hashable stored form."""
        return _SNAPSHOTS[self._key_type](key)

    def _decode_key(self, stored):
        return stored

    def _find(self, key: K) -> V | None:
        return self._entries.get(key)

    def get(self, key: K) -> V | None:
        """Return a copy of the matching value, or None on a miss."""
        value = self._current()._find(_SNAPSHOTS[self._key_type](key))
        return None if value is None else _snapshot(self._value_type, value)

    def __setitem__(self, key: K, value: V) -> None:
        if _copies.get() is not None:
            raise TypeError("a Map is read-only while packets are processed")
        key = self._encode_key(key)
        value = _snapshot(self._value_type, value)
        if key not in self._entries and len(self._entries) >= self._capacity:
            raise ValueError(f"{type(self).__name__} is full (capacity {self._capacity})")
        self._entries[key] = value

    def __len__(self) -> int:
        return len(self._current()._entries)

    def items(self) -> tuple[tuple[K, V], ...]:
        """Return a snapshot of the entries in insertion order."""
        return tuple(
            (self._decode_key(key), _snapshot(self._value_type, value))
            for key, value in self._current()._entries.items()
        )

    def clone(self) -> Map[K, V]:
        """Return an independent table with the same types, capacity and entries."""
        copy = type(self)(capacity=self._capacity, _types=(self._key_type, self._value_type))
        copy._entries = dict(self._current()._entries)
        return copy


class PrefixMap(Map):
    """A longest-prefix table: insert by IPv4Network, look up by IPv4Address."""

    @classmethod
    def _check_key_type(cls, kind) -> None:
        if kind is not IPv4Address:
            raise TypeError(f"{cls.__name__} keys must be IPv4Address, got {kind!r}")

    def _encode_key(self, key: IPv4Network) -> tuple[int, int]:
        if type(key) is not IPv4Network:
            raise TypeError(f"expected an IPv4Network, got {type(key).__name__}")
        return key.prefixlen, int(key.network_address)

    def _decode_key(self, stored: tuple[int, int]) -> IPv4Network:
        length, address = stored
        return IPv4Network((address, length))

    def _find(self, key: IPv4Address):
        address = int(key)
        for length in range(32, -1, -1):
            shift = 32 - length
            value = self._entries.get((length, address >> shift << shift))
            if value is not None:
                return value
        return None


class Counter:
    """A fixed array of packet counters constructed with Counter(size=n)."""

    __slots__ = ("_counts", "_size")

    def __init__(self, *, size: int):
        if type(size) is not int:
            raise TypeError("size must be an integer")
        if size <= 0:
            raise ValueError(f"size must be positive, got {size}")
        self._size = size
        self._counts: dict[int, int] = {}  # Only nonzero counters are stored.

    @property
    def size(self) -> int:
        return self._size

    def _current(self) -> Counter:
        copies = _copies.get()
        return self if copies is None else copies.get(self, self)

    def _index(self, index: int) -> int:
        if isinstance(index, IntEnum):
            index = int.__index__(index)
        if type(index) not in (int, Port) and not is_unsigned_type(type(index)):
            raise TypeError(f"a counter index must be an integer, got {type(index).__name__}")
        if not 0 <= index < self._size:
            raise IndexError(f"counter index must be in [0, {self._size - 1}], got {index}")
        return int(index)

    @staticmethod
    def _require_management() -> None:
        if _copies.get() is not None:
            raise TypeError("a Counter cannot be read while packets are processed")

    def count(self, index: int) -> None:
        """Add one packet to the selected counter."""
        index = self._index(index)
        counts = self._current()._counts
        counts[index] = counts.get(index, 0) + 1

    def read(self, index: int) -> int:
        """Return one count, outside packet processing only."""
        self._require_management()
        return self._counts.get(self._index(index), 0)

    def values(self) -> tuple[int, ...]:
        """Return every count in index order, outside packet processing only."""
        self._require_management()
        return tuple(self._counts.get(index, 0) for index in range(self._size))

    def clone(self) -> Counter:
        """Return an independent array with the same size and counts."""
        copy = type(self)(size=self._size)
        copy._counts = dict(self._current()._counts)
        return copy


@contextmanager
def activate(copies: dict):
    """Redirect each original resource to its copy; forbid Map assignment and Counter reads."""
    token = _copies.set(dict(copies))
    try:
        yield
    finally:
        _copies.reset(token)
