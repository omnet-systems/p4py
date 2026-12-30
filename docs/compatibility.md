# Compatibility and known limits for 0.1.0rc2

The first backend emits P4₁₆ for the BMv2 v1model software switch. The simulator calls the original Python function. The [verification guide](verification.md) lists the commands and release evidence.

## Environments

| Component | Supported profile | How it is checked |
| --- | --- | --- |
| Python | CPython 3.11, 3.12, 3.13 and 3.14 | Clean wheel installs, command line, simulator and generated code |
| Host for integration | Ubuntu 26.04.1 LTS on Linux x86-64 | New user and network namespaces, three virtual ports and file input |
| P4 compiler | p4c-bm2-ss 1.2.5.20 | P4₁₆ with core.p4 and v1model.p4 |
| Switch | BMv2 simple_switch 1.15.9 | Frame captures, table installation, replacement and counter reads |
| Other switches, OSes and hardware | Unverified | No claims about ASIC support, line rate, physical stages or available memory |

## Example matrix

Every row has positive and negative cases in both the Python and switch suites. The [original contracts](../examples/README.md) give the exact fixtures.

| Example | Python | BMv2 | What the comparison checks |
| --- | --- | --- | --- |
| [Forwarding](../examples/forwarding.py) | Pass | Pass | Port 1, full bytes, truncated header |
| [Ethernet switch](../examples/ethernet_switch.py) | Pass | Pass | Exact MAC, empty table, insert, replacement, port zero |
| [IPv4 router](../examples/ipv4_router.py) | Pass | Pass | /0 and /24 routes, TTL, both MACs, IPv4 checksum |
| [VLAN](../examples/vlan.py) | Pass | Pass | Insert tag 100, preserve discriminator, reject existing tag |
| [Firewall](../examples/firewall.py) | Pass | Pass | Prefix membership and non-IP traffic |
| [ECMP](../examples/ecmp.py) | Pass | Pass | TCP source port parity and UDP drop |
| [NAT](../examples/nat.py) | Pass | Pass | One-way IPv4/TCP translation, both checksums, payload and padding |
| [Telemetry](../examples/telemetry.py) | Pass | Pass | Persistent counters including a count before a drop |
| [ARP](../examples/arp.py) | Pass | Pass | Ethernet/IPv4 request, non-ARP and malformed layout |
| [Protocol dispatch](../examples/protocol_dispatch.py) | Pass | Pass | EtherType alone, including unknown types |

## What is parsed

Every frame starts with a 14-byte Ethernet header. Exclude preamble and FCS. The compiler adds parsers only for reachable layer accesses. A program that reads only Ethernet can forward an opaque payload, even if its EtherType usually implies IP. Once a layer is in the parse plan, a recognized but malformed instance drops before user code or counters run. Inspect `report.json` for the inferred paths and extraction bounds.

A TCP or UDP read after a check for IPv4 or IPv6 adds transport parsing for the possible IP families at that point. If all TCP reads are guarded by IPv6 presence, IPv4 TCP bytes stay opaque. Reading TCP without a family guard enables both families. The parser combines these requirements across all branches before running the callback.

| Layer | Accepted layout and operations |
| --- | --- |
| Ethernet | Read destination, source and EtherType. Write either MAC address. |
| 802.1Q | Reading VLANs enables up to two 0x8100 tags. A third recognized tag drops. Insert one outer tag on proven untagged input or remove the proven outer tag. A checked `u12` lookup can supply the VLAN ID. Read header aliases again after a structural edit. |
| ARP | Ethernet hardware and IPv4 protocol, lengths 6 and 4. Read fields. |
| IPv4 | Version 4, IHL 5, no fragments. Write TTL. Address replacement requires proven TCP for checksum repair. |
| IPv6 | Fixed base header. Recognized extension headers are rejected. Write hop limit. |
| TCP | Data offset 5 over IPv4 or IPv6. Write source and destination ports. Checksum input ends at the IP length, excluding Ethernet padding. |
| UDP | Fixed header, length at least 8 and within the IP payload. Read fields. |
| ICMPv4 and ICMPv6 | First eight bytes. Read type, code, checksum and remaining 32 bits. |
| Custom | One separately bound Ethernet discriminator per fixed byte-aligned header, 1 to 256 bytes. Fields are fixed-width unsigned values, MAC or IP addresses. |

A send emits the edited frame once. A drop emits nothing and preserves completed counter operations. Incoming checksums are left unchecked. A send recomputes dirty IPv4 and TCP checksums and preserves untouched ones. The test set includes frames up to 1514 bytes. Deployment MTU and larger frame support are outside this evidence.

## What the compiler accepts

- Start from a source file with one final `if __name__ == "__main__": run(receive)` guard. The name can identify a synchronous Python function or a bound method. Define helpers in source files with plain positional parameters. The compiler follows their definitions and rejects recursion, dynamic dispatch and hidden mutation.
- Branch with `if`, early returns, boolean short circuiting, literal or integer enum `match`, or constant loops. Compile-time dictionaries and tuples support constant integer indices. Tuples and IP networks support membership. Runtime allocation, unbounded iteration, arbitrary I/O and exceptions in callbacks are unsupported.
- Addition, subtraction and bitwise AND use inferred ranges. Prove that values fit before writing a field, constructing an unsigned value or selecting a port. Unsigned widths span 1 to 128 bits. Signed intermediate values cannot be used as unsigned hardware operands. No implicit wrapping or saturation.
- The current expansion limits are 64 items per sequence, 32 active calls including the callback, 4096 statement and expression visits, and at most 4096 nodes and 128 levels in a single expanded expression. Exceeding a budget gives a target diagnostic.
- Use one named binding per resource. Exact maps and IPv4 longest-prefix maps support one lookup per table per execution path. Store the result in a local to reuse it. Keys and values need fixed widths. Records are flat dataclasses with scalar fields. Packet callbacks can count packets, but management owns counter reads and table updates.
- The unicast port range is 0 through 510. BMv2 reserves 511 for drop. The fixture wires ports 0, 1 and 2. The build describes logical resource sizes. It cannot predict how much memory a switch has available at load time.
- One callback chooses one send or drop. Multicast, recirculation, arbitrary payload access, custom checksum algorithms, mutable registers and deployment controllers are outside this release.

See the [Python subset](python-subset.md), [type rules](type-system.md), [packet model](packet-model.md) and [target contract](hardware-targets.md) for details.
