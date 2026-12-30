"""v1model parser states and checksum plan. See headers.py for wire layouts."""

from .headers import EXTENSIONS, LAYERS, TRANSPORTS
from .ir import Plan

# A fixed IPv6 TCP segment has at most 65535 - 20 payload bytes.
MAX_TCP_DATA = 65535 - 20


def header_name(layer: str) -> str:
    """Keep custom names outside the P4 keywords and built-in header namespace."""
    return layer if layer in LAYERS or layer == "tcp_data" else "custom_" + layer


def field_name(layer: str, name: str) -> str:
    if layer not in LAYERS:
        return "f_" + name
    return "message_type" if name == "type" else name


def parser_report(plan: Plan) -> dict:
    links = [["ethernet"]]
    if "vlan" in plan.layers:
        links += [["ethernet", "vlan"], ["ethernet", "vlan", "vlan2"]]
    paths = list(links)
    for link in links:
        for layer in plan.ethertypes.values():
            if layer in plan.layers:
                paths.append([*link, layer])
                for transport in TRANSPORTS.get(layer, {}).values():
                    if (layer, transport) in plan.transports:
                        paths.append([*link, layer, transport])
    sizes = [sum(plan.layouts[p].size() for p in path) for path in paths]
    maximum = max(sizes)
    info = {
        "paths": paths,
        "max_bytes": maximum,
        "profile": "fixed headers",
        "vlan_depth": 2 if "vlan" in plan.layers else 0,
    }
    if "ipv4" in plan.layers:
        info["ipv4"] = "IHL 5, unfragmented"
    if "ipv6" in plan.layers:
        info["ipv6"] = "no extension headers"
    if "tcp" in plan.layers:
        info["tcp"] = "data offset 5"
    if "tcp" in plan.updates:
        info["tcp_payload"] = "IP length minus fixed headers, excluding Ethernet padding"
        info["max_bytes"] = max(
            maximum,
            max(
                sum(LAYERS[p].size() for p in path) + MAX_TCP_DATA - (20 if "ipv4" in path else 0)
                for path in paths
                if "tcp" in path
            ),
        )
    return info


def parser(plan, emit):
    layers = plan.layers

    def state(name, lines, selector=None, transitions=None):
        emit(f"state {name} {{", indent=1)
        for line in lines:
            emit(line, indent=2)
        if transitions:
            emit(f"transition select({selector}) {{", indent=2)
            for key, dst in transitions:
                emit(f"{key}: parse_{dst};", indent=3)
            emit("default: accept;", indent=3)
            emit("}", indent=2)
        else:
            emit("transition accept;", indent=2)
        emit("}", indent=1)

    emit("""
        parser Parse(packet_in input_packet, out headers_t hdr, inout metadata_t meta,
                     inout standard_metadata_t standard_metadata) {
    """)
    links = ["ethernet", "vlan", "vlan2"] if "vlan" in layers else ["ethernet"]
    for i, layer in enumerate(links):
        lines = [f"input_packet.extract(hdr.{layer});"]
        transitions = [
            (f"0x{et:04x}", name) for et, name in plan.ethertypes.items() if name in layers
        ]
        if len(links) > 1:
            if i < 2:
                transitions.insert(0, ("0x8100", links[i + 1]))
            else:
                lines.append("verify(hdr.vlan2.ethertype != 0x8100, error.StackOutOfBounds);")
            if layers & {"ipv4", "ipv6"}:
                lines.append(f"meta.link_size = {14 + 4 * i};")
        state("start" if i == 0 else "parse_" + layer, lines, f"hdr.{layer}.ethertype", transitions)

    for name in plan.protocols:
        state(f"parse_{name}", [f"input_packet.extract(hdr.{header_name(name)});"])
    if "arp" in layers:
        state(
            "parse_arp",
            [
                "input_packet.extract(hdr.arp);",
                "verify(hdr.arp.hardware_type == 1 && hdr.arp.protocol_type == 0x0800, error.NoMatch);",
                "verify(hdr.arp.hardware_length == 6 && hdr.arp.protocol_length == 4, error.NoMatch);",
            ],
        )
    offset = "meta.link_size" if "vlan" in layers else "14"
    for family, choices in TRANSPORTS.items():
        if family not in layers:
            continue
        transitions = [
            (proto, name) for proto, name in choices.items() if (family, name) in plan.transports
        ]
        if family == "ipv4":
            selector, length = "hdr.ipv4.protocol", "hdr.ipv4.total_length - 20"
            lines = [
                "input_packet.extract(hdr.ipv4);",
                "verify(hdr.ipv4.version == 4 && hdr.ipv4.ihl == 5, error.NoMatch);",
                "verify((hdr.ipv4.flags & 1) == 0 && hdr.ipv4.fragment_offset == 0, error.NoMatch);",
                "verify(hdr.ipv4.total_length >= 20, error.NoMatch);",
                f"verify((bit<32>)hdr.ipv4.total_length + {offset} <= standard_metadata.packet_length,"
                " error.PacketTooShort);",
            ]
        else:
            selector, length = "hdr.ipv6.next_header", "hdr.ipv6.payload_length"
            lines = [
                "input_packet.extract(hdr.ipv6);",
                "verify(hdr.ipv6.version == 6, error.NoMatch);",
                f"verify((bit<32>)hdr.ipv6.payload_length + 40 + {offset} <= standard_metadata.packet_length,"
                " error.PacketTooShort);",
                *(f"verify(hdr.ipv6.next_header != {n}, error.NoMatch);" for n in EXTENSIONS),
            ]
        if transitions:
            lines.append(f"meta.l4_length = {length};")
        state(f"parse_{family}", lines, selector, transitions)
    for name in ("tcp", "udp", "icmpv4", "icmpv6"):
        if name not in layers:
            continue
        lines = [
            f"verify(meta.l4_length >= {LAYERS[name].size()}, error.PacketTooShort);",
            f"input_packet.extract(hdr.{name});",
        ]
        if name == "tcp":
            lines.append("verify(hdr.tcp.data_offset == 5, error.NoMatch);")
            if "tcp" in plan.updates:
                lines.append(
                    "input_packet.extract(hdr.tcp_data, ((bit<32>)meta.l4_length - 20) << 3);"
                )
        if name == "udp":
            lines.append(
                "verify(hdr.udp.length >= 8 && hdr.udp.length <= meta.l4_length, error.NoMatch);"
            )
        state(f"parse_{name}", lines)
    emit("}")


def checksums(plan, emit):
    emit("control Update(inout headers_t hdr, inout metadata_t meta) {")
    emit("apply {", indent=1)
    if "ipv4" in plan.updates:
        emit(
            """
            update_checksum(meta.dirty_ipv4 && hdr.ipv4.isValid(),
                { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.diffserv, hdr.ipv4.total_length,
                  hdr.ipv4.identification, hdr.ipv4.flags, hdr.ipv4.fragment_offset,
                  hdr.ipv4.ttl, hdr.ipv4.protocol, hdr.ipv4.src, hdr.ipv4.dst },
                hdr.ipv4.checksum, HashAlgorithm.csum16);
        """,
            indent=2,
        )
    if "tcp" in plan.updates:
        # TCP checksum excludes the checksum field itself (equivalent to a
        # zero word). Extracted data spans the IP segment, never link padding.
        for family, pseudo in [
            ("ipv4", "hdr.ipv4.src, hdr.ipv4.dst, 8w0, hdr.ipv4.protocol, meta.l4_length"),
            (
                "ipv6",
                "hdr.ipv6.src, hdr.ipv6.dst, 16w0, meta.l4_length, 24w0, hdr.ipv6.next_header",
            ),
        ]:
            if (family, "tcp") in plan.transports:
                emit(
                    f"""
                    update_checksum(meta.dirty_tcp && hdr.{family}.isValid() && hdr.tcp.isValid(),
                        {{ {pseudo},
                          hdr.tcp.src_port, hdr.tcp.dst_port, hdr.tcp.sequence_number,
                          hdr.tcp.acknowledgment_number, hdr.tcp.data_offset, hdr.tcp.reserved,
                          hdr.tcp.flags, hdr.tcp.window, hdr.tcp.urgent_pointer, hdr.tcp_data.data }},
                        hdr.tcp.checksum, HashAlgorithm.csum16);
                """,
                    indent=2,
                )
    emit("}", indent=1)
    emit("}")
