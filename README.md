# P4Py

Write a packet processor as a Python function. Run it on Ethernet frames, then compile the same file into readable P4₁₆ for BMv2 `simple_switch`.

**[0.1.0rc2](https://github.com/omnet-systems/p4py/releases/tag/v0.1.0rc2)** targets v1model. Local simulation and P4 generation use Python 3.11 or newer with no runtime dependencies. Target verification uses p4c. See the [compatibility matrix](https://github.com/omnet-systems/p4py/blob/main/docs/compatibility.md) for tested versions and limits.

## Try it

To install the published wheel in a virtual environment, run

```sh
python -m pip install https://github.com/omnet-systems/p4py/releases/download/v0.1.0rc2/p4py-0.1.0rc2-py3-none-any.whl
```

The [tutorial](https://github.com/omnet-systems/p4py/blob/main/docs/tutorial.md) works with the wheel alone. To run the bundled examples, download the examples archive from the release or use a checkout.

In a fresh checkout, create a virtual environment and install from the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
echo 02000000000102000000000288b5 | python examples/forwarding.py
```

The program reads one hexadecimal frame per line. Each output line gives the decision, output port and complete transmitted bytes.

```json
{"decision":"send","port":1,"frame_hex":"02000000000102000000000288b5"}
```

## Switch by destination

The [Ethernet switch](https://github.com/omnet-systems/p4py/blob/main/examples/ethernet_switch.py) looks up the destination MAC address in a table. A miss drops the frame. Every hit selects a port, including port zero.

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

Give the switch one entry and repeat the first input. This time the frame leaves port 2.

```sh
p4py check examples/ethernet_switch.py
mkdir -p build
echo '{"ports":{"02:00:00:00:00:01":2}}' > build/ports.json
echo 02000000000102000000000288b5 | p4py simulate examples/ethernet_switch.py --entries build/ports.json
p4py build examples/ethernet_switch.py --entries build/ports.json -o build/switch
p4py table-commands build/switch
```

Inspect `build/switch/program.p4`, `source-map.json`, `resources.json`, `entries.json` and `report.json`. Add `--verify` to the build command to invoke p4c and generate BMv2's `program.json`. Initial entries stay separate from the pipeline. The last command only prints the commands to install them.

**Only run trusted programs.** Checking, simulating and building execute top-level Python. A worker process provides no sandbox. Use `p4py check --syntax-only FILE` to inspect syntax and registration without importing a program.

## Learn more

- The [tutorial](https://github.com/omnet-systems/p4py/blob/main/docs/tutorial.md) changes the policy for unknown destinations and shows how to diagnose an unsafe read.
- [Ten programs](https://github.com/omnet-systems/p4py/blob/main/examples/README.md) cover switching, routing, one-way NAT, counters, VLANs, filtering and protocol dispatch.
- [Verification](https://github.com/omnet-systems/p4py/blob/main/docs/verification.md) covers clean installs, pinned tools and packet comparisons on an isolated software switch.
- The [language contract](https://github.com/omnet-systems/p4py/blob/main/docs/language-specification.md), [Python library](https://github.com/omnet-systems/p4py/blob/main/docs/standard-library.md) and [diagnostics](https://github.com/omnet-systems/p4py/blob/main/docs/diagnostics.md) describe what you can write and how errors appear.
- [Contributing](https://github.com/omnet-systems/p4py/blob/main/CONTRIBUTING.md) links the architecture, design decisions and milestone requirements.

P4Py is released under the [Apache License 2.0](https://github.com/omnet-systems/p4py/blob/main/LICENSE).
