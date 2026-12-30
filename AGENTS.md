# Implementation brief

Codex owns architecture, integration and verification. Begin with [M1](docs/roadmap.md). Read the [language contract](docs/language-specification.md), [compiler design](docs/compiler-architecture.md) and [tests](docs/testing.md). Preserve the guarded run call and ordinary Python control flow. No dedicated switch object or mandatory decorators.

For changes after the first implementation, preserve all milestone gates. Run the [local and target checks](docs/verification.md) for the affected paths and keep the [compatibility matrix](docs/compatibility.md) accurate.

## First assignment

1. Run `python3 tests/check_spec.py`. Read examples/forwarding.py and tests/vectors.json. Add failing tests for the first two rows, missing and repeated registration, invalid port, unsupported calls and fallthrough.
2. Create pyproject.toml and src/p4py. Define a typed Decision, frame input and source span. Agree on module boundaries before parallel edits. Implement direct Python execution and a small simulation API first.
3. Capture the trusted source and lower constant send and drop returns through validated operations. Vary function names and ports in tests. Reject unsupported nodes. Never branch on example filenames or special-case fixture bytes.
4. Emit a complete v1model program and source map. Check determinism and exercise p4c and BMv2. Report exact tests, missing dependencies and failing gates. Update the roadmap with evidence.
5. Keep the default build local. No publishing, account changes or external deployments as part of implementation.

When available, Claude Code can own call resolution and diagnostics in frontend modules. agy can own simulator fixtures and independent byte-level checks. Codex owns the shared interfaces, CLI and backend. Keep edits disjoint. Verify availability first. If helpers cannot run, continue locally and report what was actually tested.
