# P4Py

Write a packet processor in Python. Test it locally. Compile it to readable P4₁₆.

**Milestone 3.** The forwarding, Ethernet switch and IPv4 router examples run directly and compile for BMv2. See the [roadmap](docs/roadmap.md) for verification evidence.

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

Use Python 3.11 or newer in a fresh virtual environment. Run these commands from the repository root.

```sh
python -m pip install -e .
echo 02000000000102000000000288b5 | python examples/forwarding.py
p4py check examples/forwarding.py
p4py build examples/forwarding.py -o build/forwarding
echo '{"ports":{"02:00:00:00:00:01":2}}' > build/ports.json
echo 02000000000102000000000288b5 | p4py simulate examples/ethernet_switch.py --entries build/ports.json
p4py build examples/ethernet_switch.py -o build/switch --entries build/ports.json
p4py table-commands build/switch
python -m unittest discover -s tests
```

Use `--verify` with `build` to compile with p4c. Only run trusted source files. The `check --syntax-only` mode and `python tests/check_spec.py` do not execute the program.

[Apache License 2.0](LICENSE)
