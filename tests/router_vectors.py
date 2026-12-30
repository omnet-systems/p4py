"""Independent stdlib packet fixtures for examples/ipv4_router.py."""

from __future__ import annotations

import struct
from ipaddress import IPv4Address

_INPUT_DST = bytes.fromhex("020000000001")
_INPUT_SRC = bytes.fromhex("020000000002")
_ETH_IPV4 = 0x0800
_IDENT = 0x1234

ROUTES = {
    "routes": {
        "0.0.0.0/0": {
            "port": 1,
            "src": "02:00:00:00:01:01",
            "next_hop": "02:00:00:00:01:02",
        },
        "192.0.2.0/24": {
            "port": 2,
            "src": "02:00:00:00:02:01",
            "next_hop": "02:00:00:00:02:02",
        },
    }
}


def _mac_bytes(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def _pad(frame: bytes, minimum: int = 60) -> bytes:
    need = max(0, minimum - len(frame))
    return frame + bytes(((0xA1 + i) & 0xFF) or 1 for i in range(need))


def checksum(data: bytes) -> int:
    """Compute the RFC 1071 16-bit one's-complement internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4_header(
    *,
    version: int = 4,
    ihl: int = 5,
    dscp_ecn: int = 0,
    total_length: int = 20,
    ident: int = _IDENT,
    flags_frag: int = 0,
    ttl: int = 2,
    proto: int = 253,
    src: str = "198.51.100.1",
    dst: str = "192.0.2.8",
    options: bytes = b"",
) -> bytes:
    ver_ihl = ((version & 0xF) << 4) | (ihl & 0xF)
    head = (
        struct.pack(
            "!BBHHHBBH4s4s",
            ver_ihl,
            dscp_ecn,
            total_length,
            ident,
            flags_frag,
            ttl,
            proto,
            0,
            IPv4Address(src).packed,
            IPv4Address(dst).packed,
        )
        + options
    )
    csum = checksum(head)
    return head[:10] + csum.to_bytes(2, "big") + head[12:]


def ipv4_frame(
    *,
    src: str = "198.51.100.1",
    dst: str = "192.0.2.8",
    ttl: int = 2,
    proto: int = 253,
    payload: bytes = b"",
) -> bytes:
    """Build an Ethernet + fixed IPv4 frame with deterministic nonzero padding to >= 60 bytes."""
    eth = _INPUT_DST + _INPUT_SRC + _ETH_IPV4.to_bytes(2, "big")
    header = _ipv4_header(total_length=20 + len(payload), ttl=ttl, proto=proto, src=src, dst=dst)
    return _pad(eth + header + payload)


def _forward(frame: bytes, prefix: str) -> tuple[int, bytes]:
    route = ROUTES["routes"][prefix]
    ip = bytearray(frame[14:34])
    ip[8] -= 1
    ip[10:12] = b"\x00\x00"
    ip[10:12] = checksum(bytes(ip)).to_bytes(2, "big")
    out = (
        _mac_bytes(route["next_hop"])
        + _mac_bytes(route["src"])
        + frame[12:14]
        + bytes(ip)
        + frame[34:]
    )
    return route["port"], out


def router_cases() -> list[tuple[str, bytes, int | None, bytes | None]]:
    """Return (name, input_frame, expected_port, expected_output_frame) tuples."""
    eth_ipv4 = _INPUT_DST + _INPUT_SRC + _ETH_IPV4.to_bytes(2, "big")

    def forwarded(name: str, frame: bytes, prefix: str) -> tuple[str, bytes, int, bytes]:
        port, out = _forward(frame, prefix)
        return (name, frame, port, out)

    return [
        forwarded("lpm_24_ttl2", ipv4_frame(dst="192.0.2.8", ttl=2), "192.0.2.0/24"),
        forwarded("lpm_0_default", ipv4_frame(dst="192.0.3.8", ttl=64), "0.0.0.0/0"),
        forwarded("ttl_255_forward", ipv4_frame(dst="192.0.2.8", ttl=255), "192.0.2.0/24"),
        forwarded(
            "payload_preserve_padding",
            ipv4_frame(
                src="198.51.100.2", dst="192.0.2.42", ttl=10, proto=17, payload=b"hello-p4py"
            ),
            "192.0.2.0/24",
        ),
        forwarded(
            "payload_no_padding",
            ipv4_frame(
                src="198.51.100.3",
                dst="203.0.113.5",
                ttl=5,
                proto=253,
                payload=bytes(range(1, 33)),
            ),
            "0.0.0.0/0",
        ),
        ("ttl_0_drop", ipv4_frame(dst="192.0.2.8", ttl=0), None, None),
        ("ttl_1_drop", ipv4_frame(dst="192.0.2.8", ttl=1), None, None),
        ("non_ipv4_drop", _pad(_INPUT_DST + _INPUT_SRC + (0x86DD).to_bytes(2, "big")), None, None),
        ("bad_version_drop", _pad(eth_ipv4 + _ipv4_header(version=6, ihl=5, ttl=2)), None, None),
        ("bad_ihl_short_drop", _pad(eth_ipv4 + _ipv4_header(version=4, ihl=4, ttl=2)), None, None),
        (
            "bad_total_length_short_drop",
            _pad(eth_ipv4 + _ipv4_header(total_length=19, ttl=2)),
            None,
            None,
        ),
        (
            "ipv4_options_drop",
            _pad(
                eth_ipv4 + _ipv4_header(ihl=6, total_length=24, ttl=2, options=b"\x01\x01\x01\x00")
            ),
            None,
            None,
        ),
        (
            "ipv4_more_fragments_drop",
            _pad(eth_ipv4 + _ipv4_header(flags_frag=0x2000, ttl=2)),
            None,
            None,
        ),
        (
            "ipv4_fragment_offset_drop",
            _pad(eth_ipv4 + _ipv4_header(flags_frag=0x0001, ttl=2)),
            None,
            None,
        ),
        ("truncated_ipv4_header_drop", ipv4_frame(dst="192.0.2.8", ttl=2)[:33], None, None),
        (
            "truncated_ipv4_payload_drop",
            _pad(eth_ipv4 + _ipv4_header(total_length=50, ttl=2)),
            None,
            None,
        ),
    ]
