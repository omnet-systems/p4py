# Contributing

Use Python 3.11 or newer. Read the [roadmap](docs/roadmap.md) and [implementation brief](AGENTS.md) before changing the programming model.

## Design

- [Vision](docs/vision.md) and [design decisions](docs/design-decisions.md)
- [Language contract](docs/language-specification.md), [Python subset](docs/python-subset.md) and [types](docs/type-system.md)
- [Packets](docs/packet-model.md), [standard library](docs/standard-library.md) and [simulation](docs/simulation.md)
- [Compiler architecture](docs/compiler-architecture.md), [hardware targets](docs/hardware-targets.md) and [diagnostics](docs/diagnostics.md)
- [Testing requirements](docs/testing.md), [example contracts](examples/README.md) and [compatibility](docs/compatibility.md)

## Checks

Run `python3 tests/check_spec.py` without external dependencies to validate the design snapshot. In a fresh virtual environment install the project and run the fast suite.

```sh
python -m pip install -e .
python -m unittest discover -s tests
```

The [verification guide](docs/verification.md) explains the separate target suite, pinned tools, packaging and offline wheel checks. A local machine without the target can still run the fast suite. Record which checks actually ran. A release requires all gates.

For a language change include the smallest Python example, expected behavior, one rejection case, target implications and the rationale. Add simulator and compiler tests alongside the change. For a lowering change compare complete frame bytes and decisions independently on BMv2. Keep seed values and a reproducer for mismatches.

Use synthetic packets on isolated interfaces. Never execute untrusted construction code with access to secrets. Remove private paths and credentials from logs before sharing them.
