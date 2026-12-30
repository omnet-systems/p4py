"""Write a packet processor in Python and compile it to P4₁₆."""

from .compiler import build, check
from .control import table_commands
from .diagnostics import Error, Span
from .headers import VLAN, Ethernet
from .protocols import bind, protocol
from .resources import MAC, Counter, Map, PrefixMap
from .runtime import Session, run
from .values import Decision, Frame, Port, Result, drop, send
from .widths import UNSIGNED_TYPES

__all__ = [
    "MAC",
    "VLAN",
    "Counter",
    "Decision",
    "Error",
    "Ethernet",
    "Frame",
    "Map",
    "Port",
    "PrefixMap",
    "Result",
    "Session",
    "Span",
    "bind",
    "build",
    "check",
    "drop",
    "protocol",
    "run",
    "send",
    "table_commands",
]

for _uint in UNSIGNED_TYPES:
    globals()[_uint.__name__] = _uint
    __all__.append(_uint.__name__)
