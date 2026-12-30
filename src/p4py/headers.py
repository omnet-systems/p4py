"""Fixed wire layouts, in network bit order. Each type owns its validation."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from .resources import MAC


@dataclass(frozen=True)
class Field:
    bits: int
    kind: type = int
    writable: bool = False

    def validate(self, value):
        if self.kind is int:
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError("Expected an integer field value")
            if not 0 <= value < 1 << self.bits:
                raise ValueError(f"Expected a value in [0, {(1 << self.bits) - 1}]")
        elif type(value) is not self.kind:
            raise TypeError(f"Expected {self.kind.__name__}")
        return value


class Header:
    layout: dict[str, Field]

    def __init__(self, **fields):
        self._dirty = set()
        if fields.keys() != self.layout.keys():
            raise TypeError(f"Expected fields {', '.join(self.layout)}")
        for name, field in self.layout.items():
            object.__setattr__(self, name, field.validate(fields[name]))

    def __setattr__(self, name, value):
        if name != "_dirty":
            field = self.layout.get(name)
            if field is None or not field.writable:
                raise AttributeError(f"Cannot write {type(self).__name__}.{name}")
            field.validate(value)
            self._dirty.add(name)
        object.__setattr__(self, name, value)

    @classmethod
    def size(cls):
        return sum(f.bits for f in cls.layout.values()) // 8

    @classmethod
    def parse(cls, raw: bytes):
        remaining = 8 * cls.size()
        if len(raw) * 8 != remaining:
            raise ValueError(f"Expected {cls.size()} bytes")
        word = int.from_bytes(raw, "big")
        fields = {}
        for name, field in cls.layout.items():
            remaining -= field.bits
            number = (word >> remaining) & ((1 << field.bits) - 1)
            if field.kind is MAC:
                fields[name] = MAC.from_bytes(number.to_bytes(6, "big"))
            else:
                fields[name] = field.kind(number)
        return cls(**fields)

    def __bytes__(self):
        word = 0
        for name, field in self.layout.items():
            word = (word << field.bits) | int(getattr(self, name))
        return word.to_bytes(self.size(), "big")


class Ethernet(Header):
    dst: MAC
    src: MAC
    ethertype: int
    layout = {"dst": Field(48, MAC, True), "src": Field(48, MAC, True), "ethertype": Field(16)}


class IPv4(Header):
    src: IPv4Address
    dst: IPv4Address
    ttl: int
    checksum: int
    layout = {
        "version": Field(4),
        "ihl": Field(4),
        "diffserv": Field(8),
        "total_length": Field(16),
        "identification": Field(16),
        "flags": Field(3),
        "fragment_offset": Field(13),
        "ttl": Field(8, writable=True),
        "protocol": Field(8),
        "checksum": Field(16),
        "src": Field(32, IPv4Address, True),
        "dst": Field(32, IPv4Address, True),
    }


class VLAN(Header):
    vid: int
    priority: int
    dei: int
    ethertype: int
    layout = {"priority": Field(3), "dei": Field(1), "vid": Field(12), "ethertype": Field(16)}

    def __init__(self, *, vid: int, priority: int = 0, dei: int = 0, ethertype: int = 0):
        super().__init__(priority=priority, dei=dei, vid=vid, ethertype=ethertype)


class ARP(Header):
    layout = {
        "hardware_type": Field(16),
        "protocol_type": Field(16),
        "hardware_length": Field(8),
        "protocol_length": Field(8),
        "opcode": Field(16),
        "src_mac": Field(48, MAC),
        "src": Field(32, IPv4Address),
        "dst_mac": Field(48, MAC),
        "dst": Field(32, IPv4Address),
    }


class IPv6(Header):
    layout = {
        "version": Field(4),
        "traffic_class": Field(8),
        "flow_label": Field(20),
        "payload_length": Field(16),
        "next_header": Field(8),
        "hop_limit": Field(8, writable=True),
        "src": Field(128, IPv6Address),
        "dst": Field(128, IPv6Address),
    }


class TCP(Header):
    layout = {
        "src_port": Field(16, writable=True),
        "dst_port": Field(16, writable=True),
        "sequence_number": Field(32),
        "acknowledgment_number": Field(32),
        "data_offset": Field(4),
        "reserved": Field(3),
        "flags": Field(9),
        "window": Field(16),
        "checksum": Field(16),
        "urgent_pointer": Field(16),
    }


class UDP(Header):
    layout = {
        "src_port": Field(16),
        "dst_port": Field(16),
        "length": Field(16),
        "checksum": Field(16),
    }


class ICMP(Header):
    layout = {"type": Field(8), "code": Field(8), "checksum": Field(16), "rest": Field(32)}


# Declaration order is deparser order. Mutually exclusive layers never both emit.
LAYERS = {
    "ethernet": Ethernet,
    "vlan": VLAN,
    "vlan2": VLAN,
    "arp": ARP,
    "ipv4": IPv4,
    "ipv6": IPv6,
    "tcp": TCP,
    "udp": UDP,
    "icmpv4": ICMP,
    "icmpv6": ICMP,
}
ETHERTYPES = {0x0800: "ipv4", 0x86DD: "ipv6", 0x0806: "arp"}
TRANSPORTS = {
    "ipv4": {6: "tcp", 17: "udp", 1: "icmpv4"},
    "ipv6": {6: "tcp", 17: "udp", 58: "icmpv6"},
}
EXTENSIONS = (0, 43, 44, 50, 51, 60, 135, 139, 140)
