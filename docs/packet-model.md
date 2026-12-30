# From bytes to fields and back

Ethernet is the required outer frame for the initial target. Inputs exclude preamble and FCS. Require 14 bytes. Preserve payload and padding byte for byte. Ethernet fields are dst, src and ethertype. All multibyte fields use network byte order.

Infer the smallest supported parse graph from reachable reads and writes. For instance, an IPv4 TTL read adds EtherType 0x0800, an IPv4 presence bit and header length checks. An unknown EtherType leaves the remaining bytes opaque. An absent optional layer returns None. A recognized but truncated required header is an error. Drop detected malformed frames before user code. Never silently treat them as a lookup miss.

## Progressive coverage

- Start with untagged Ethernet. Add 802.1Q (0x8100), ARP, fixed IPv4 and fixed IPv6. Parse supported VLAN stacks to an explicit bound. Reject over-depth recognized stacks under that profile.
- Add TCP, UDP, ICMPv4 and ICMPv6 with length checks. Do not infer a transport header in non-initial fragments. In the initial IPv4 profile reject options and fragmented IPv4 when processing requires an unsupported layout. Document the profile in the build report. Apply the same rule to unsupported IPv6 extension chains.
- Use src, dst, src_port, dst_port, ttl, ethertype, sequence_number and checksum. Singular attributes select the outermost instance. Plural views support bounded indexing with presence checks.
- Custom @protocol classes declare fields in wire order. Bind a transition separately with bind(Ethernet, Telemetry, ethertype=0x88B5). Reject duplicate discriminators, ambiguous layouts and unbounded cycles. Raw payload reads require proven bounds and target support.

## Editing

A field write changes the packet view immediately. Structural insert_after and remove repair supported protocol links and invalidate old views. For VLAN insertion the former Ethernet discriminator moves to the tag and Ethernet points to the tag. Removal reverses the operation. Emit valid headers in wire order exactly once followed by untouched bytes.

Track checksum dependencies, including pseudo-headers. Recompute a dirty supported IPv4 checksum once on send. A TTL-only change leaves the transport checksum unchanged. Preserve untouched checksums. Report verification policy separately from updates. Reject edits requiring unavailable payload or checksum support. Custom error callbacks and manual checksum control require explicit target support and are deferred beyond the initial profile.
