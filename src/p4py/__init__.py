"""Write a packet processor in Python and compile it to P4₁₆."""
from .compiler import build, check
from .control import table_commands
from .diagnostics import Error, Span
from .headers import Ethernet, VLAN
from .protocols import bind, protocol
from .widths import UNSIGNED_TYPES
from .resources import Counter, MAC, Map, PrefixMap
from .runtime import Session, run
from .values import Decision, Frame, Port, Result, drop, send

__all__ = ["Counter", "Decision", "Error", "Ethernet", "Frame", "MAC", "Map", "Port", "PrefixMap", "Result", "VLAN",
           "Session", "Span", "bind", "build", "check", "drop", "protocol", "run", "send", "table_commands"]

for _uint in UNSIGNED_TYPES:
    globals()[_uint.__name__] = _uint
    __all__.append(_uint.__name__)
