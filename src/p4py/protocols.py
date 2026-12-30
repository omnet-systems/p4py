"""Explicit wire layouts and direct Ethernet transitions, scoped to a program."""

from __future__ import annotations

import inspect
import re
import sys
from ipaddress import IPv4Address, IPv6Address
from typing import get_type_hints

from .headers import ETHERTYPES, LAYERS, Ethernet, Field, Header
from .resources import MAC
from .widths import is_unsigned_type

_BINDINGS = "__p4py_protocols__"
_ADDRESS_BITS = {MAC: 48, IPv4Address: 32, IPv6Address: 128}


def protocol(cls):
    """Declare a fixed, byte-aligned wire header using annotations in wire order."""
    if not isinstance(cls, type) or cls.__bases__ != (object,):
        raise TypeError("@protocol expects a plain class without inherited fields")
    layer = re.sub(r"(?<!^)(?=[A-Z])", "_", cls.__name__).lower()
    if layer in {
        *LAYERS,
        "vlans",
        "ingress",
        "remove",
        "insert_after",
        "tcp_data",
        "serialize",
    } or not re.fullmatch(r"[a-z][a-z_0-9]*", layer):
        raise ValueError("Invalid or reserved packet layer name")
    fields = {}
    for name, kind in get_type_hints(cls).items():
        if (
            not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*", name)
            or name == "layout"
            or hasattr(Header, name)
            or name in vars(cls)
        ):
            raise ValueError(f"Expected a field annotation without a default for {name}")
        if is_unsigned_type(kind):
            fields[name] = Field(kind.bits, int, True)
        elif kind in _ADDRESS_BITS:
            fields[name] = Field(_ADDRESS_BITS[kind], kind, True)
        else:
            raise TypeError(f"Give {name} a fixed width such as u16 or MAC")
    if any(not n.startswith("__") for n in vars(cls)):
        raise TypeError("Custom header classes only contain annotations")
    width = sum(f.bits for f in fields.values())
    if not fields or width % 8 or width > 2048:
        raise ValueError("A protocol needs a byte-aligned layout of 1 to 256 bytes")
    return type(
        cls.__name__, (Header,), {"__module__": cls.__module__, "layout": fields, "_layer": layer}
    )


def bind(parent, child, *, ethertype: int):
    """Bind a single custom layout to a previously unused Ethernet discriminator."""
    if (
        parent is not Ethernet
        or not inspect.isclass(child)
        or not issubclass(child, Header)
        or "_layer" not in vars(child)
    ):
        raise ValueError("Only Ethernet to @protocol transitions are supported")
    if type(ethertype) is not int or not 0 <= ethertype <= 65535:
        raise ValueError("EtherType must fit in 16 bits")
    # Keep separate files and separately captured sessions independent.
    namespace = sys._getframe(1).f_globals
    bindings = namespace.setdefault(_BINDINGS, {})
    if (
        ethertype in ETHERTYPES
        or ethertype == 0x8100
        or child._layer in bindings
        or any(key == ethertype for key, _ in bindings.values())
    ):
        raise ValueError("Duplicate EtherType or ambiguous custom packet layout")
    bindings[child._layer] = ethertype, child


def protocols(env):
    return env.get(_BINDINGS, {})
