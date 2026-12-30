# Evidence required

The snapshot checker validates document links, source syntax, the registration idiom and fixture shape only. The expected outputs in [vectors.json](../tests/vectors.json) are specifications, never measured results.

1. Add unit tests for byte decoding, decision validation, source spans and each error code. Test a 13-byte truncated frame and a 14-byte header locally. Use full 60-byte frames without FCS for baseline device comparisons.
2. Parameterize Python simulation over the fixture file. Each row starts fresh and installs entries before input. Compare the entire expected object. Add packet sequences for counters and replacement of entries.
3. Generate P4 twice in independent directories. Compare artifacts byte for byte. Compile with the pinned compiler. Validate schema and installed entries independently from packet behavior.
4. Run BMv2 in an isolated fixture with no production interfaces. Confirm readiness and a known forwarding control before checking negative cases. Observe all test ports and require no unexpected duplicates. A timeout alone on an unhealthy fixture is inconclusive. Use parser tests for frames rejected by the transport before injection.
5. Exercise all example rows, independently recompute checksum expectations and compare both simulators to the fixture. Include random bounded fields with recorded seeds. Save a minimal reproducer on divergence.

The fast suite needs no external toolchain. Integration jobs may report unavailable locally. Required release jobs fail if dependencies are missing or any required case is skipped. Record versions, counts, exclusions and artifacts per run.

Follow the [verification guide](verification.md) for the commands, tool pins and clean wheel checks. The [compatibility matrix](compatibility.md) links each example to the behavior under test.
