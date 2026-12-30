# Implementation order

| Milestone | Deliverable | Exit condition |
| --- | --- | --- |
| M1 | Python package skeleton, direct simulation and P4 emission for forwarding.py | First two vectors pass locally, generated P4 compiles and full frame exits BMv2 port 1 unchanged. Negative registration and return tests pass. |
| M2 | Map, schema and control-plane fixture | Same build gives a miss and a hit after inserting one entry. Rebuild artifacts remain stable. |
| M3 | IPv4, optional narrowing, dataclasses, helper methods and PrefixMap | Router checks cover competing prefixes, TTL boundaries, MAC rewrite and checksum. Unsafe reads and narrowing fail. |
| M4 | Broader packet and state support | Remaining example contracts pass, including TCP checksum updates. Validate ARP, VLAN, IPv6, TCP, UDP, ICMPv4 and ICMPv6 in supported profiles. |
| M5 | Release candidate | Install built wheel into a clean environment. Run documented tutorial, diagnostics and all ten examples through both paths. Publish compatibility matrix, known limits and verification evidence. |

Keep deployment, PyPI upload and release tagging separate from building artifacts. Confirm distribution ownership and dependency licensing before release. Defer commercial hardware claims until independent target tests exist.

## Scope discipline

Complete the smallest end-to-end path before generalizing. A missing backend is a recorded blocker for its gate, while independent frontend and simulation work continues. Add capabilities through explicit target checks. Keep examples and tests synchronized with every approved API change.
