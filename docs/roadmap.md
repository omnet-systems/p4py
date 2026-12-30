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

## Verified milestones

- **M1** passed the 41-test fast suite on CPython 3.11 and 3.14. Both tests in
  `python tests/target.py` passed with p4c-bm2-ss 1.2.5.20 and simple_switch 1.15.9.
  Independent builds matched byte for byte. Five full frames from 60 to 1514 bytes
  left port 1 unchanged in a private Linux network namespace. File input confirmed
  a drop at 13 bytes and an intact 14-byte header on send.
- **M2** passed 76 fast tests and three target tests on Python 3.11 with the
  same tools. On a single switch instance the empty MAC table dropped a frame,
  an installed entry forwarded it to port 2, a different key missed, and
  replacing the entry selected port 0. The test also checked the compiled table
  and action schemas, installed key, complete output bytes and rebuild stability.
- **M3** added fixed IPv4 parsing, range checks, helpers and longest-prefix
  routing. The target suite checks 16 router cases and the empty-table miss on
  BMv2, including /0 and /24, TTL boundaries, both rewritten MACs, payload and
  padding, checksum bytes, and malformed packets. A second policy checks
  arithmetic widening and scalar reads captured before a packet edit.
- **M4** passed 172 fast tests on CPython 3.11 and 3.14 and 15 target tests
  on 3.11. All ten original examples compiled twice with identical artifacts.
  Python and BMv2 checks include 40 seeded TCP translations, malformed input,
  stacked tags, counters before drops and ARP, IPv6, UDP and both ICMP families.
  Separate programs exercise custom headers, saved values across VLAN edits,
  unsigned comparisons and resource aliases across modules.
- **M5** validated the 0.1.0rc1 wheel in isolated environments on CPython
  3.11.14, 3.12.12, 3.13.11 and 3.14.4. The release checks cover the
  [tutorial](tutorial.md), all ten programs, diagnostics, reproducibility
  and captured switch output. The [compatibility matrix](compatibility.md)
  records supported features and limits. The [verification guide](verification.md)
  describes the checks and how to reproduce the 51-case example archive.
  The attached release report records per-interpreter counts and hashes.

## Release candidate follow-up

Use 0.1.0rc2 for new installations. It rejects ambiguous table updates before
simulation or compilation. In 0.1.0rc1, two spellings of the same MAC in one
batch could choose different ports on the two paths. A separate fix keeps
transport parsing on the IP families selected by the program. The new switch
tests also alternate IPv4 and IPv6 TCP edits on a single pipeline and use a
checked 12-bit table value to insert a VLAN tag.
