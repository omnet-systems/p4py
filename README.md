# P4Py

Write a packet processor in Python. Test it locally. Compile it to readable P4₁₆.

**Design preview.** This repository defines the API and acceptance tests for the first implementation. The examples use a proposed package. No compiler or simulator ships in this snapshot.

```python
from p4py import MAC, Map, Port, drop, run, send

ports = Map[MAC, Port](capacity=4096)

def receive(packet):
    port = ports.get(packet.ethernet.dst)
    if port is None:
        return drop()
    return send(port)

if __name__ == "__main__":
    run(receive)
```

A packet arrives on one device. Look up its destination in a map populated by the control plane. A missing entry drops the packet. A hit sends it to the selected port. Each device can use the same program with different entries.

The intended workflow starts with ordinary Python files and local tests. The first compiler backend will produce P4 for BMv2 simple_switch using v1model. Hardware support requires separate validation.

## Start here

- [Vision](docs/vision.md) and [decision record](docs/design-decisions.md) explain the scope.
- [Language](docs/language-specification.md), [Python subset](docs/python-subset.md) and [types](docs/type-system.md) define program semantics.
- [Packets](docs/packet-model.md), [library](docs/standard-library.md) and [examples](examples/README.md) describe the Python API.
- [Compiler](docs/compiler-architecture.md), [targets](docs/hardware-targets.md) and [diagnostics](docs/diagnostics.md) describe lowering and failure modes.
- [Simulation](docs/simulation.md), [verification](docs/testing.md) and the [roadmap](docs/roadmap.md) define release gates.
- [Implementation brief](AGENTS.md) and [contributing](CONTRIBUTING.md) give the first task and checks.

Run `python3 tests/check_spec.py` today to check the design snapshot. It needs only Python 3.11+ and does not execute examples.

[Apache License 2.0](LICENSE)
