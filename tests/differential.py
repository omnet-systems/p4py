"""Independent stdlib seeded differential packet generator for M4 NAT."""

from __future__ import annotations

import random
import struct
from collections.abc import Iterator
from ipaddress import IPv4Address

from protocol_vectors import tcp_frame
from router_vectors import checksum

ORIG_SRC = "192.0.2.4"
TRANSLATED_SRC = "198.51.100.4"
MAX_FRAME_LEN = 1514
_FIXED_PAYLOAD_LENGTHS = (0, 1, 2, 5, 6, 7, 11, 99, 511, 1459, 1460)


def _rand_dst(rng: random.Random) -> str:
    first = rng.randint(1, 223)
    if first == 127:
        first = 203
    return f"{first}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _corrupt_u16(buf: bytearray, offset: int, rng: random.Random) -> None:
    value = int.from_bytes(buf[offset : offset + 2], "big")
    buf[offset : offset + 2] = (value ^ rng.randint(1, 0xFFFF)).to_bytes(2, "big")


def _tcp_pseudo(buf: bytes | bytearray, tcp_len: int) -> bytes:
    return struct.pack("!4s4sBBH", bytes(buf[26:30]), bytes(buf[30:34]), 0, buf[23], tcp_len)


def _recompute_checksums(frame: bytes) -> bytes:
    """Recompute IPv4 header and TCP checksums from scratch, ignoring Ethernet padding."""
    buf = bytearray(frame)
    total_length = int.from_bytes(buf[16:18], "big")
    tcp_end = 14 + total_length
    tcp_len = total_length - 20

    buf[24:26] = b"\x00\x00"
    buf[24:26] = checksum(bytes(buf[14:34])).to_bytes(2, "big")

    buf[50:52] = b"\x00\x00"
    pseudo = _tcp_pseudo(buf, tcp_len)
    buf[50:52] = checksum(pseudo + bytes(buf[34:tcp_end])).to_bytes(2, "big")
    return bytes(buf)


def _translate_nat(frame: bytes, new_src: str = TRANSLATED_SRC) -> bytes:
    buf = bytearray(frame)
    buf[26:30] = IPv4Address(new_src).packed
    return _recompute_checksums(bytes(buf))


def _zero_tcp_csum_payload(*, dst: str, src_port: int, window: int, tail: bytes) -> bytes:
    """Derive a 2-byte payload prefix so the translated TCP checksum is 0x0000."""
    probe = bytearray(
        tcp_frame(
            src=TRANSLATED_SRC,
            dst=dst,
            src_port=src_port,
            payload=b"\x00\x00" + tail,
        )
    )
    probe[48:50] = window.to_bytes(2, "big")
    total_length = int.from_bytes(probe[16:18], "big")
    tcp_end = 14 + total_length
    tcp_len = total_length - 20
    probe[50:52] = b"\x00\x00"
    pseudo = _tcp_pseudo(probe, tcp_len)
    pair = checksum(pseudo + bytes(probe[34:tcp_end])).to_bytes(2, "big")
    return pair + tail


def _verify_expected(frame: bytes, payload_len: int) -> None:
    total_length = 40 + payload_len
    tcp_end = 14 + total_length
    tcp_len = 20 + payload_len
    assert 60 <= len(frame) <= MAX_FRAME_LEN
    assert int.from_bytes(frame[16:18], "big") == total_length
    assert frame[26:30] == IPv4Address(TRANSLATED_SRC).packed
    assert checksum(frame[14:34]) == 0
    assert checksum(_tcp_pseudo(frame, tcp_len) + frame[34:tcp_end]) == 0


def _build_case(
    label: str,
    rng: random.Random,
    *,
    payload: bytes,
    dst: str | None = None,
    src_port: int | None = None,
    window: int | None = None,
    corrupt_ip: bool = False,
    corrupt_tcp: bool = False,
) -> tuple[str, bytes, bytes]:
    dst = _rand_dst(rng) if dst is None else dst
    src_port = rng.randint(1, 65535) if src_port is None else src_port
    window = rng.randint(0, 65535) if window is None else window

    buf = bytearray(tcp_frame(src=ORIG_SRC, dst=dst, src_port=src_port, payload=payload))
    buf[48:50] = window.to_bytes(2, "big")

    payload_end = 54 + len(payload)
    if len(buf) > payload_end:
        pad_len = len(buf) - payload_end
        buf[payload_end:] = bytes(rng.randint(1, 255) for _ in range(pad_len))

    clean_input = _recompute_checksums(bytes(buf))
    expected = _translate_nat(clean_input, TRANSLATED_SRC)
    _verify_expected(expected, len(payload))

    inp = bytearray(clean_input)
    if corrupt_ip:
        _corrupt_u16(inp, 24, rng)
    if corrupt_tcp:
        _corrupt_u16(inp, 50, rng)
    return (label, bytes(inp), expected)


def nat_cases(seed: int = 0xB4C0, count: int = 40) -> Iterator[tuple[str, bytes, bytes]]:
    """Yield (label, input_frame_bytes, expected_frame_bytes) NAT success cases."""
    rng = random.Random(seed)
    emitted = 0

    def _emit(case: tuple[str, bytes, bytes]) -> tuple[str, bytes, bytes]:
        nonlocal emitted
        emitted += 1
        return case

    for length in _FIXED_PAYLOAD_LENGTHS:
        if emitted >= count:
            return
        yield _emit(
            _build_case(
                f"fixed_len_{length}",
                rng,
                payload=rng.randbytes(length),
            )
        )

    for label, tail_len in (("zero_tcp_csum_len2", 0), ("zero_tcp_csum_len7", 5)):
        if emitted >= count:
            return
        dst = _rand_dst(rng)
        src_port = rng.randint(1, 65535)
        window = rng.randint(0, 65535)
        payload = _zero_tcp_csum_payload(
            dst=dst,
            src_port=src_port,
            window=window,
            tail=rng.randbytes(tail_len),
        )
        case = _build_case(
            label,
            rng,
            payload=payload,
            dst=dst,
            src_port=src_port,
            window=window,
        )
        assert case[2][50:52] == b"\x00\x00"
        yield _emit(case)

    corrupt_specs = (
        ("corrupt_ipv4_csum_len3", 3, True, False),
        ("corrupt_tcp_csum_len13", 13, False, True),
        ("corrupt_both_csum_len64", 64, True, True),
    )
    for label, length, corrupt_ip, corrupt_tcp in corrupt_specs:
        if emitted >= count:
            return
        yield _emit(
            _build_case(
                label,
                rng,
                payload=rng.randbytes(length),
                corrupt_ip=corrupt_ip,
                corrupt_tcp=corrupt_tcp,
            )
        )

    random_index = 0
    while emitted < count:
        length = rng.randint(0, 1460)
        corrupt_ip = rng.random() < 0.25
        corrupt_tcp = rng.random() < 0.25
        yield _emit(
            _build_case(
                f"rand_{random_index:02d}_len_{length}",
                rng,
                payload=rng.randbytes(length),
                corrupt_ip=corrupt_ip,
                corrupt_tcp=corrupt_tcp,
            )
        )
        random_index += 1
