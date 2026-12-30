# Proposed Python surface

| Symbol | Contract |
| --- | --- |
| run(fn) | Register a single synchronous packet function. Capture it for compilation or simulate locally. |
| send(port), drop() | Construct immutable decisions. The outer return selects the outcome. |
| MAC(text), Port | Validate six hex octets and target port values respectively. Integer literals are contextual ports. |
| `Map[K,V](capacity=n)` | Exact lookup with positive fixed capacity. Unpopulated keys miss. |
| PrefixMap[IPv4Address,V] | Longest matching IPv4Network wins, including /0. Look up by address. |
| resource.get(key) | One lookup per evaluation. Return an optional copy. None is reserved for misses. |
| Counter(size=n) | Planned fixed array of packet counters. count(index) requires a proven index. |
| VLAN(vid=n) | Planned tag with default priority and drop eligibility zero. |
| protocol, bind | Planned custom layout and parser registration. |

Use Python dataclasses for records and ipaddress for network membership. Validate constants during construction. Defer ternary priority rules, mutable registers and atomic read-modify-write until a target-specific concurrency contract exists.

## Populating resources

Construction and test setup may assign entries with resource[key] = value. Replacing the same key consumes no extra slot. Reject excess entries, invalid types and out-of-range values before simulation or deployment. Packet callbacks cannot assign entries. Emit initial entries separately from the pipeline, with stable resource identifiers, key encodings and action parameters. Loading a pipeline alone does not install those entries.

One named module binding identifies each public resource in the first release. Distinct declarations must remain distinct. Aliases reference the same table. Reject ambiguous exports. Each session starts from a fresh copy of construction state. Counter reads belong to tests and management. Never promise a cross-packet order beyond the selected target.
