# Local execution

The Python runtime supplies packet views, typed resources and immutable decisions. A local session accepts a callback, configuration snapshot and ingress metadata. For each raw frame, parse the supported plan, invoke the original Python callable once unless parsing failed, finalize edits and return an observable result. No P4 installation is needed.

For direct script mode read one hex-encoded frame per line from stdin until EOF. Emit one JSON object per input with decision, port and frame_hex. Use null for port and frame_hex on drop. Report invalid hex as an input error distinct from a malformed Ethernet frame. CLI simulation and direct execution must agree. A future PCAP adapter can share this byte-oriented interface.

Fresh sessions reset entries and counters. Sequential frames in one session preserve state. Preserve Python arithmetic and validate field writes. A validation failure is never reinterpreted as an ordinary drop. Return a separate error for unsupported behavior.

For differential tests, give BMv2 the same resources, ingress metadata and bytes. Compare outputs independently of Python's serializer. Compare state after a synchronization barrier. Serialize stateful test inputs until concurrency semantics have explicit tests.
