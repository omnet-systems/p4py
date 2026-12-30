# First target and limits

Target P4₁₆ using core.p4 and v1model.p4, with p4c and BMv2 simple_switch. Pin compatible revisions in the integration environment and record actual versions before claiming support. Start with a fixture using ingress port 0 and output ports 1 and 2. Validate target-reserved drop values separately from port width.

Generate parser, checksum verification, ingress, egress, checksum update and deparser blocks and instantiate V1Switch. Empty blocks are explicit. Convert parser errors into terminal drops in ingress. For a unicast send assign the validated egress specification. For drop use mark_to_drop and ensure later writes cannot reverse the decision. No implicit CPU fallback.

Report inferred paths and maximum extraction depth, key bits, action parameter bits, requested table sizes, persistent objects, checksum operations and unsupported features. For a 4096-entry MAC map report 48 exact key bits and the configured port width. Separate logical requests from physical allocation. Physical stage count, memory consumption and line rate remain unknown without target evidence.

## Reference material

- [P4₁₆ specification](https://archive.p4.org/wp-content/uploads/2024/10/P4-16-spec-v1.2.5.html)
- [Reference compiler](https://github.com/p4lang/p4c)
- [v1model interface](https://github.com/p4lang/p4c/blob/main/p4include/v1model.p4)
- [Behavioral model](https://github.com/p4lang/behavioral-model)

An additional target must declare architecture bindings, legal ports, widths, checksum support, resource limits and verification fixtures. BMv2 results alone do not establish ASIC compatibility.
