"""Portable values and the unicast port profile of simple_switch."""

from dataclasses import dataclass
from typing import Literal

MAX_PORT = 510  # 511 is the target's reserved drop value.


class Port(int):
    def __new__(cls, number: int):
        if not isinstance(number, int) or isinstance(number, bool):
            raise TypeError("a port must be an integer")
        if not 0 <= number <= MAX_PORT:
            raise ValueError(f"port must be in [0, {MAX_PORT}], got {number}")
        return super().__new__(cls, number)


@dataclass(frozen=True)
class Decision:
    decision: Literal["send", "drop"]
    port: Port | None = None

    def __post_init__(self):
        if self.decision == "send":
            object.__setattr__(self, "port", Port(self.port))
        elif self.decision != "drop" or self.port is not None:
            raise ValueError("expected send(port) or drop()")


def send(port: int) -> Decision:
    return Decision("send", Port(port))


def drop() -> Decision:
    return Decision("drop")


@dataclass(frozen=True)
class Frame:
    data: bytes
    ingress: int = 0

    def __post_init__(self):
        if not isinstance(self.data, bytes):
            raise TypeError("frame data must be bytes")
        object.__setattr__(self, "ingress", Port(self.ingress))


@dataclass(frozen=True)
class Result:
    decision: Decision
    frame: bytes | None

    @property
    def port(self) -> Port | None:
        return self.decision.port

    def to_dict(self) -> dict:
        return {
            "decision": self.decision.decision,
            "port": self.port,
            "frame_hex": self.frame.hex() if self.frame is not None else None,
        }
