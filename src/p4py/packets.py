"""Python packet parser and serializer, independent of generated target code."""
from .headers import Ethernet, IPv4, Header
from .values import Frame


class Malformed(Exception):
    """The requested parse plan cannot extract a recognized header."""


def internet_checksum(data: bytes) -> int:
    """One's complement checksum, including an implicit zero low byte for odd lengths."""
    total = (sum(data[::2]) << 8) + sum(data[1::2])
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


class Packet:
    def __init__(self, frame: Frame, layers: set[str]):
        self.ingress = frame.ingress
        self._wire = frame.data
        self._offset = 0
        self._headers: list[Header] = []
        self.ethernet = self._extract(Ethernet)
        self.ipv4 = None
        if "ipv4" in layers and self.ethernet.ethertype == 0x0800:
            available = len(self._wire) - self._offset
            self.ipv4 = ip = self._extract(IPv4)
            if (ip.version != 4 or ip.ihl != 5 or ip.flags & 1 or ip.fragment_offset != 0
                    or not 20 <= ip.total_length <= available):
                raise Malformed

    def _extract(self, kind):
        end = self._offset + kind.size()
        if end > len(self._wire):
            raise Malformed
        value = kind.parse(self._wire[self._offset:end])
        self._offset = end
        self._headers.append(value)
        return value

    def serialize(self) -> bytes:
        ip = self.ipv4
        if ip is not None and ip._dirty:
            object.__setattr__(ip, "checksum", 0)
            object.__setattr__(ip, "checksum", internet_checksum(bytes(ip)))
        return b"".join(bytes(header) for header in self._headers) + self._wire[self._offset:]
