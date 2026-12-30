"""Independent stdlib packet fixtures for the seven M4 example programs."""

from __future__ import annotations

import struct
from ipaddress import IPv4Address, IPv6Address

from router_vectors import checksum, ipv4_frame

_INPUT_DST = bytes.fromhex("020000000001")
_INPUT_SRC = bytes.fromhex("020000000002")
_BROADCAST = bytes.fromhex("ffffffffffff")
_ETH_IPV4 = 0x0800
_ETH_ARP = 0x0806
_ETH_VLAN = 0x8100
_ETH_IPV6 = 0x86DD
_ETH_CUSTOM = 0x88B5

ENTRIES = {
    "nat": {
        "translations": {
            "192.0.2.4": "198.51.100.4",
        }
    }
}


def _pad(frame: bytes, minimum: int = 60) -> bytes:
    need = max(0, minimum - len(frame))
    return frame + bytes(((0xA1 + i) & 0xFF) or 1 for i in range(need))


def _eth_frame(ethertype: int, payload: bytes = b"", *, dst: bytes = _INPUT_DST) -> bytes:
    return _pad(dst + _INPUT_SRC + ethertype.to_bytes(2, "big") + payload)


def _vlan_insert(frame: bytes, vid: int = 100) -> bytes:
    return (
        frame[:12] + _ETH_VLAN.to_bytes(2, "big") + (vid & 0x0FFF).to_bytes(2, "big") + frame[12:]
    )


def _ipv6_frame(payload: bytes = b"ipv6ok") -> bytes:
    header = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(payload),
        59,
        64,
        IPv6Address("2001:db8::1").packed,
        IPv6Address("2001:db8::2").packed,
    )
    return _eth_frame(_ETH_IPV6, header + payload)


def _udp_frame(
    *,
    src: str = "192.0.2.4",
    dst: str = "203.0.113.9",
    src_port: int = 1001,
    dst_port: int = 53,
    payload: bytes = b"udp!",
) -> bytes:
    length = 8 + len(payload)
    udp_zero = struct.pack("!HHHH", src_port, dst_port, length, 0) + payload
    pseudo = struct.pack(
        "!4s4sBBH", IPv4Address(src).packed, IPv4Address(dst).packed, 0, 17, length
    )
    csum = checksum(pseudo + udp_zero) or 0xFFFF
    udp = struct.pack("!HHHH", src_port, dst_port, length, csum) + payload
    return ipv4_frame(src=src, dst=dst, ttl=64, proto=17, payload=udp)


def tcp_frame(
    *,
    src: str = "192.0.2.4",
    dst: str = "203.0.113.9",
    src_port: int = 1001,
    payload: bytes = b"",
) -> bytes:
    """Build an Ethernet + fixed IPv4 + fixed TCP frame with valid IPv4 and TCP checksums."""
    header_zero = struct.pack(
        "!HHIIBBHHH",
        src_port,
        80,
        0x01020304,
        0x05060708,
        0x50,
        0x18,
        0x4000,
        0,
        0,
    )
    segment_zero = header_zero + payload
    pseudo = struct.pack(
        "!4s4sBBH",
        IPv4Address(src).packed,
        IPv4Address(dst).packed,
        0,
        6,
        len(segment_zero),
    )
    csum = checksum(pseudo + segment_zero)
    segment = header_zero[:16] + csum.to_bytes(2, "big") + header_zero[18:] + payload
    return ipv4_frame(src=src, dst=dst, ttl=64, proto=6, payload=segment)


def arp_frame() -> bytes:
    """Build a valid Ethernet/IPv4 ARP request padded to 60 bytes."""
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        _ETH_IPV4,
        6,
        4,
        1,
        _INPUT_SRC,
        IPv4Address("192.0.2.1").packed,
        b"\x00" * 6,
        IPv4Address("192.0.2.2").packed,
    )
    return _eth_frame(_ETH_ARP, arp, dst=_BROADCAST)


def protocol_cases() -> dict[str, list[tuple[str, bytes, int | None, bytes | None]]]:
    """Return per-example (label, input, expected_port, expected_output) vectors for M4."""
    untagged_custom = _eth_frame(_ETH_CUSTOM, b"vlan-body")
    untagged_ipv4 = ipv4_frame(src="192.0.2.8", dst="203.0.113.1")
    tagged_vid200 = _vlan_insert(untagged_ipv4, vid=200)
    tagged_vid100 = _vlan_insert(untagged_custom, vid=100)

    fw_allow_1 = ipv4_frame(src="192.0.2.8", dst="203.0.113.1")
    fw_allow_2 = ipv4_frame(src="192.0.2.255", dst="203.0.113.1")
    fw_deny = ipv4_frame(src="192.0.3.8", dst="203.0.113.1")

    tcp_1001 = tcp_frame(src_port=1001, payload=b"odd")
    tcp_1002 = tcp_frame(src_port=1002, payload=b"even")

    tel_ipv4_1 = ipv4_frame(src="192.0.2.1", dst="203.0.113.1")
    tel_ipv4_2 = ipv4_frame(src="192.0.2.2", dst="203.0.113.2", payload=b"pkt2")

    arp_req = arp_frame()
    ipv6 = _ipv6_frame()
    custom = _eth_frame(_ETH_CUSTOM, b"opaque")

    return {
        "vlan": [
            (
                "untagged_custom_insert_vid_100",
                untagged_custom,
                2,
                _vlan_insert(untagged_custom, vid=100),
            ),
            (
                "untagged_ipv4_insert_vid_100",
                untagged_ipv4,
                2,
                _vlan_insert(untagged_ipv4, vid=100),
            ),
            ("already_tagged_vid_200_drop", tagged_vid200, None, None),
            ("already_tagged_vid_100_drop", tagged_vid100, None, None),
        ],
        "firewall": [
            ("allowed_192_0_2_8", fw_allow_1, 1, fw_allow_1),
            ("allowed_subnet_broadcast", fw_allow_2, 1, fw_allow_2),
            ("denied_192_0_3_8_drop", fw_deny, None, None),
            ("arp_drop", arp_req, None, None),
            ("ipv6_drop", ipv6, None, None),
        ],
        "ecmp": [
            ("tcp_odd_src_port_1001", tcp_1001, 1, tcp_1001),
            ("tcp_even_src_port_1002", tcp_1002, 2, tcp_1002),
            ("udp_drop", _udp_frame(src_port=1001), None, None),
            ("arp_drop", arp_req, None, None),
        ],
        "nat": [
            (
                "nat_empty_payload_padded",
                tcp_frame(src="192.0.2.4", dst="203.0.113.9", src_port=1001, payload=b""),
                1,
                tcp_frame(src="198.51.100.4", dst="203.0.113.9", src_port=1001, payload=b""),
            ),
            (
                "nat_odd_payload_padded",
                tcp_frame(src="192.0.2.4", dst="203.0.113.9", src_port=1001, payload=b"abc"),
                1,
                tcp_frame(src="198.51.100.4", dst="203.0.113.9", src_port=1001, payload=b"abc"),
            ),
            (
                "nat_even_payload_padded",
                tcp_frame(src="192.0.2.4", dst="203.0.113.9", src_port=1002, payload=b"abcd"),
                1,
                tcp_frame(src="198.51.100.4", dst="203.0.113.9", src_port=1002, payload=b"abcd"),
            ),
            (
                "nat_odd_payload_no_padding",
                tcp_frame(
                    src="192.0.2.4", dst="203.0.113.9", src_port=1003, payload=b"hello-nat-odd"
                ),
                1,
                tcp_frame(
                    src="198.51.100.4", dst="203.0.113.9", src_port=1003, payload=b"hello-nat-odd"
                ),
            ),
            (
                "nat_missing_entry_drop",
                tcp_frame(src="192.0.2.99", dst="203.0.113.9", src_port=1001, payload=b"miss"),
                None,
                None,
            ),
            ("nat_udp_unmatched_drop", _udp_frame(src="192.0.2.4"), None, None),
            ("nat_arp_unmatched_drop", arp_req, None, None),
        ],
        "telemetry": [
            ("arp_count_0", arp_req, None, None),
            ("ipv4_first_count_1", tel_ipv4_1, 1, tel_ipv4_1),
            ("ipv4_second_count_1", tel_ipv4_2, 1, tel_ipv4_2),
        ],
        "arp": [
            ("arp_request_send_2", arp_req, 2, arp_req),
            ("ipv4_drop", fw_allow_1, None, None),
            ("unknown_ethertype_drop", custom, None, None),
            ("truncated_arp_drop", arp_req[:41], None, None),
        ],
        "protocol_dispatch": [
            ("ethertype_ipv4_port_1", fw_allow_1, 1, fw_allow_1),
            ("ethertype_ipv6_port_2", ipv6, 2, ipv6),
            ("ethertype_unknown_drop", custom, None, None),
            ("ethertype_arp_drop", arp_req, None, None),
        ],
    }
