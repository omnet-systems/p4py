"""Explicit unsigned widths u1 through u128. Arithmetic widens to int, never truncates."""

from typing import ClassVar


class _Unsigned(int):
    __slots__ = ()
    bits: ClassVar[int]

    def __new__(cls, value, /):
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"Expected an integer {cls.__name__} value")
        if not 0 <= value < 1 << cls.bits:
            raise ValueError(f"Expected a {cls.__name__} value in [0, {(1 << cls.bits) - 1}]")
        return super().__new__(cls, value)


_TYPES = {
    bits: type(f"u{bits}", (_Unsigned,), {"__slots__": (), "__module__": __name__, "bits": bits})
    for bits in range(1, 129)
}
UNSIGNED_TYPES = tuple(_TYPES.values())


def unsigned_type(width: int) -> type:
    """Return the canonical type for a width, so unsigned_type(8) is u8."""
    if not isinstance(width, int) or isinstance(width, bool):
        raise TypeError("Expected an integer width")
    if width not in _TYPES:
        raise ValueError("Expected a width in [1, 128]")
    return _TYPES[width]


def is_unsigned_type(kind) -> bool:
    """Whether kind is exactly one of u1 through u128. Subclasses are excluded."""
    return type(kind) is type and kind in UNSIGNED_TYPES


globals().update({kind.__name__: kind for kind in _TYPES.values()})
__all__ = ["unsigned_type", "is_unsigned_type", *(kind.__name__ for kind in _TYPES.values())]
