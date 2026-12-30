"""Python packet view. Parsing failures are distinct from invalid program operations."""
from dataclasses import dataclass

from .resources import MAC
from .values import Frame


@dataclass
class Ethernet:
    dst: MAC
    src: MAC
    ethertype: int


class Malformed(Exception):
    """The requested parse plan cannot extract a recognized header."""


class Packet:
    def __init__(self, frame: Frame):
        if len(frame.data) < 14:
            raise Malformed
        self.ingress = frame.ingress
        data = frame.data
        self.ethernet = Ethernet(MAC.from_bytes(data[:6]), MAC.from_bytes(data[6:12]),
                                 int.from_bytes(data[12:14], "big"))
        self._payload = data[14:]

    def serialize(self) -> bytes:
        header = self.ethernet
        return (bytes(header.dst) + bytes(header.src) + header.ethertype.to_bytes(2, "big")
                + self._payload)
