"""Python packet parser and serializer, independent of generated target code."""

from __future__ import annotations

from .headers import ARP, EXTENSIONS, LAYERS, TRANSPORTS, VLAN, Ethernet, Header, IPv4, IPv6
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
    def __init__(self, frame: Frame, plan):
        layers = plan.layers
        self.ingress = frame.ingress
        self._wire = frame.data
        self._offset = 0
        self._headers: list[Header] = []
        self._transports = plan.transports
        self.ethernet = self._extract(Ethernet)
        self.vlans = (None, None)
        self.arp = self.ipv4 = self.ipv6 = None
        self.tcp = self.udp = self.icmpv4 = self.icmpv6 = None
        link = self.ethernet.ethertype
        if "vlan" in layers:
            tags = []
            while link == 0x8100:
                if len(tags) == 2:
                    raise Malformed
                tag = self._extract(VLAN)
                tags.append(tag)
                link = tag.ethertype
            self.vlans = tuple(tags + [None] * (2 - len(tags)))

        available = len(self._wire) - self._offset
        if "arp" in layers and link == 0x0806:
            self.arp = arp = self._extract(ARP)
            if (arp.hardware_type, arp.protocol_type, arp.hardware_length, arp.protocol_length) != (
                1,
                0x0800,
                6,
                4,
            ):
                raise Malformed
        elif "ipv4" in layers and link == 0x0800:
            self.ipv4 = ip = self._extract(IPv4)
            if (
                ip.version != 4
                or ip.ihl != 5
                or ip.flags & 1
                or ip.fragment_offset != 0
                or not 20 <= ip.total_length <= available
            ):
                raise Malformed
            self._transport("ipv4", ip.protocol, ip.total_length - 20)
        elif "ipv6" in layers and link == 0x86DD:
            self.ipv6 = ip = self._extract(IPv6)
            if (
                ip.version != 6
                or ip.payload_length > available - 40
                or ip.next_header in EXTENSIONS
            ):
                raise Malformed
            self._transport("ipv6", ip.next_header, ip.payload_length)
        for name, (ethertype, kind) in plan.protocols.items():
            setattr(self, name, self._extract(kind) if link == ethertype else None)

    def _extract(self, kind):
        end = self._offset + kind.size()
        if end > len(self._wire):
            raise Malformed
        value = kind.parse(self._wire[self._offset : end])
        self._offset = end
        self._headers.append(value)
        return value

    def _transport(self, family, discriminator, length):
        name = TRANSPORTS[family].get(discriminator)
        if (family, name) not in self._transports:
            return
        kind = LAYERS[name]
        if length < kind.size():
            raise Malformed
        transport = self._extract(kind)
        if name == "udp" and not 8 <= transport.length <= length:
            raise Malformed
        if name == "tcp" and transport.data_offset != 5:
            raise Malformed
        self._transport_length = length
        setattr(self, name, transport)

    @property
    def vlan(self):
        return self.vlans[0]

    def insert_after(self, parent, tag):
        if parent is not Ethernet or not isinstance(tag, VLAN) or self.vlan is not None:
            raise ValueError("Expected an untagged Ethernet frame and a VLAN header")
        object.__setattr__(tag, "ethertype", self.ethernet.ethertype)
        object.__setattr__(self.ethernet, "ethertype", 0x8100)
        self.vlans = (tag, None)
        self._headers.insert(1, tag)

    def remove(self, tag):
        if not isinstance(tag, VLAN) or tag is not self.vlan:
            raise ValueError("Only the current outer tag can be removed")
        object.__setattr__(self.ethernet, "ethertype", tag.ethertype)
        self.vlans = (self.vlans[1], None)
        self._headers.pop(1)

    def _tcp_checksum(self):
        length = self._transport_length
        if self.ipv4 is not None:
            ip = self.ipv4
            pseudo = ip.src.packed + ip.dst.packed + b"\x00\x06" + length.to_bytes(2, "big")
        else:
            ip = self.ipv6
            pseudo = ip.src.packed + ip.dst.packed + length.to_bytes(4, "big") + b"\0\0\0\x06"
        # Exclude Ethernet padding even when those bytes are nonzero.
        payload = self._wire[self._offset : self._offset + length - 20]
        object.__setattr__(self.tcp, "checksum", 0)
        checksum = internet_checksum(pseudo + bytes(self.tcp) + payload)
        object.__setattr__(self.tcp, "checksum", checksum)

    def serialize(self) -> bytes:
        ip = self.ipv4
        if ip is not None and ip._dirty:
            object.__setattr__(ip, "checksum", 0)
            object.__setattr__(ip, "checksum", internet_checksum(bytes(ip)))
        if self.tcp is not None and (self.tcp._dirty or (ip and ip._dirty & {"src", "dst"})):
            self._tcp_checksum()
        return b"".join(bytes(header) for header in self._headers) + self._wire[self._offset :]
