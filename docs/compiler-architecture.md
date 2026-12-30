# Compiler architecture

Implement in Python. Use the standard AST and a small typed representation owned by the project. Keep compilation stages callable from tests without a CLI process.

| Stage | Input → output | Invariant |
| --- | --- | --- |
| Capture | trusted file → callback, source references, frozen constants and resources | Execute construction once in a fresh worker. Keep live Python objects inside that process. |
| Resolve | callable → source graph | Follow functions and methods by identity. Bind positional arguments, preserve order and reject cycles. |
| Analyze | graph → typed control flow | Track ranges, optional validity, aliases and effects on every path. Retain Python spans. |
| Plan | typed operations → parse graph, lookups, edits and decisions | Validate profile capabilities, parse depth, checksum coverage and action dependencies. |
| Lower | plan → v1model program and schema | Allocate deterministic symbols and metadata. Record origin for every generated block. |
| Verify | P4 and source map → artifacts or mapped diagnostics | Capture tool versions and exit codes. Never label emission as successful target compilation. |

## First vertical example

For forwarding.py generate Ethernet extraction, a parser-error guard and a single port assignment. Emit Ethernet and leave the original payload intact. For ethernet_switch.py lower the lookup into an exact destination table with a hit action writing port and presence metadata. The default action clears presence. Branch on presence once. No sentinel port is needed.

For ipv4_router.py, synthesize a longest-prefix table with a flattened route record. A hit populates MACs and port. Keep TTL guards ahead of the lookup. Update checksums after all writes. A drop must skip later forwarding writes even when nested inside a helper.

## Reproducible output

Emit program.p4, source-map.json, resources.json, entries.json and report.json in a staging directory. Publish the set only after a successful pass. Sort unordered collections by stable source identity, preserve semantic ordering and avoid memory IDs, wall-clock timestamps or absolute host paths. Include schema versions. Keep tool logs separate. Compare clean builds with identical source, configuration and tool versions. Record user-supplied configuration digests without embedding secrets.

Construction executes arbitrary Python. A subprocess separates state but provides no security boundary. Never compile unknown submissions with credentials or on a privileged runner. Expose a syntax-only check that never imports the program.

## Reading a build directory

Treat the directory as generated output. Each build produces `program.p4`, a mapping for every generated line, a versioned schema in `resources.json`, encoded initial entries in `entries.json` and a report. Verified builds also include `program.json`. Source-backed mappings use one-based Python spans. Generated infrastructure names the P4 symbol and line.

The report includes a SHA-256 digest of the sorted JSON configuration. The `artifacts_sha256` object covers every other emitted file. The `build_sha256` value covers the UTF-8 report serialized with sorted keys, two-space indentation and a final newline, omitting that one field. These checks help detect edits before replacing a previous build. Use a fresh directory if you changed an artifact or have output from an older compiler. Keep a single writer per output directory.

Review entries and program constants before sharing artifacts. The schema describes requested capacity and bit widths. Physical placement and memory use remain unknown.
