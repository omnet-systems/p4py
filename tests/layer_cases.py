"""Wire fixtures for the fixed-header profile. No runtime or compiler imports."""

import struct
from ipaddress import IPv6Address

from router_vectors import ipv4_frame

ETHERNET = bytes.fromhex("020000000001020000000002")

DISPATCH = """from p4py import run, send, drop

def handle(p):
    if p.vlans[1] is not None:
        if p.vlans[1].vid == 42:
            return send(2)
        return drop()
    if p.udp is not None:
        if p.udp.dst_port == 53:
            return send(1)
        return send(2)
    if p.icmpv4 is not None:
        if p.icmpv4.type == 8:
            return send(1)
        return drop()
    if p.icmpv6 is not None:
        if p.icmpv6.type == 128:
            return send(2)
        return drop()
    if p.tcp is not None:
        if p.tcp.sequence_number == 0x01020304:
            return send(2)
        return drop()
    if p.ipv6 is not None and p.ipv6.hop_limit == 32:
        return send(1)
    return send(2)

if __name__ == "__main__":
    run(handle)
"""

REMOVE_TAG = """from p4py import run, send, drop

def handle(p):
    tag = p.vlan
    if tag is None:
        return drop()
    p.remove(tag)
    return send(1)

if __name__ == "__main__":
    run(handle)
"""


def v6(next_header, data, *, length=None, version=6):
    size = len(data) if length is None else length
    header = struct.pack(
        "!IHBB16s16s",
        version << 28,
        size,
        next_header,
        32,
        IPv6Address("2001:db8::1").packed,
        IPv6Address("2001:db8::ff").packed,
    )
    return (ETHERNET + b"\x86\xdd" + header + data).ljust(60, b"\xab")


def tagged(data, vid):
    return data[:12] + struct.pack("!HH", 0x8100, vid) + data[12:]


def layer_cases():
    udp = struct.pack("!HHHH", 1234, 53, 11, 0x2345) + b"dns"
    tcp = struct.pack("!HHIIHHHH", 1001, 80, 0x01020304, 0, 0x5002, 1024, 0, 0)
    ipv4_udp = ipv4_frame(proto=17, payload=udp)
    ipv6_udp = v6(17, udp)
    double = tagged(tagged(ipv6_udp, 42), 11)
    return [
        ("ipv4 udp", ipv4_udp, 1),
        ("ipv6 udp", ipv6_udp, 1),
        ("other port", v6(17, udp[:2] + b"\x00\x50" + udp[4:]), 2),
        ("ipv4 icmp", ipv4_frame(proto=1, payload=bytes.fromhex("0800f7ff00000000")), 1),
        ("ipv6 icmp", v6(58, bytes.fromhex("8000000000000000")), 2),
        ("ipv6 tcp", v6(6, tcp), 2),
        ("ipv6 tcp bad sequence", v6(6, tcp[:4] + bytes(4) + tcp[8:]), None),
        ("ipv6 no next header", v6(59, b""), 1),
        ("single vlan", tagged(ipv4_udp, 42), 1),
        ("double vlan", double, 2),
        ("too many tags", tagged(double, 100), None),
        ("vlan truncated", ETHERNET + bytes.fromhex("81000001"), None),
        ("ipv6 truncated", ipv6_udp[:52], None),
        ("ipv6 bad version", v6(17, udp, version=4), None),
        ("ipv6 missing payload", v6(17, udp, length=14), None),
        ("ipv6 extension", v6(0, bytes(8)), None),
        ("ipv6 fragment", v6(44, bytes(8)), None),
        ("ipv6 short icmp", v6(58, bytes(7)), None),
        ("ipv4 short icmp", ipv4_frame(proto=1, payload=bytes(7)), None),
        ("udp length small", ipv4_frame(proto=17, payload=bytes(8)), None),
        ("udp length large", v6(17, udp[:-1]), None),
        ("udp truncated", ipv4_frame(proto=17, payload=udp[:6]), None),
        ("tcp short despite padding", ipv4_frame(proto=6, payload=tcp[:19]), None),
        ("tcp offset too small", v6(6, tcp[:12] + b"\x40" + tcp[13:]), None),
        ("tcp options", v6(6, tcp[:12] + b"\x60" + tcp[13:] + bytes(4)), None),
        ("unknown ethertype", ETHERNET + b"\x88\xb5" + bytes(46), 2),
    ]
