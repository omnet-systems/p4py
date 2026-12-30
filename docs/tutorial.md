# Try two forwarding policies

Build a two-port switch in Python. First, drop a frame when its destination is unknown. Next, send unknown destinations to port 1. The same two test frames will show exactly what changed.

## Install

Use Python 3.11 or newer. In a fresh checkout, install from the repository root.

```console
$ python3 -m venv .venv
$ . .venv/bin/activate
$ python -m pip install .
```

If you downloaded the [release wheel](https://github.com/omnet-systems/p4py/releases/tag/v0.1.0rc2), use `python -m pip install ./p4py-0.1.0rc2-py3-none-any.whl` for the last command. Keep the environment active. Work in an empty directory for the rest of this tutorial.

## Write the policy

Save this program as `switch.py`.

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

Each frame calls `receive` once after parsing succeeds. A lookup returns a port or `None`. Check for `None` explicitly because port zero is valid.

The first command below reads syntax and checks the guarded registration. The second executes construction and analyzes the callback. Only use the latter on trusted files. The same trust requirement applies to running, simulating and building a program.

```sh
p4py check --syntax-only switch.py
p4py check switch.py
```

The second report describes an exact table with a 48-bit key and a 9-bit action parameter. Its `verified` field stays false until a target compiler accepts the generated program.

## Simulate two frames

The first frame is addressed to `02:00:00:00:00:01`. The second ends its destination address in `03`. Both are 60-byte Ethernet frames without a frame check sequence.

```sh
printf '%s\n' \
  02000000000102000000000288b500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 \
  02000000000302000000000288b500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 > frames.txt
python switch.py < frames.txt
```

Both frames drop because the map starts empty. Each output line looks like this.

```json
{"decision":"drop","port":null,"frame_hex":null}
```

Install one entry in a new simulator session and replay both frames.

```sh
printf '%s\n' '{"ports":{"02:00:00:00:00:01":2}}' > ports.json
p4py simulate switch.py --entries ports.json < frames.txt
```

The first result now contains `"port": 2` and the entire original frame. The second frame still drops.

## Inspect the compiled program

Keep a copy of the first policy for comparison. Building works locally without p4c.

```sh
cp switch.py strict.py
p4py build strict.py --entries ports.json -o build/strict
p4py table-commands build/strict
```

Open `build/strict/program.p4` to see the parser, table and forwarding branches. The table command prints a line you can inspect before loading it into a separate test switch.

```text
table_add p4py_ports hit_p4py_ports 0x020000000001 => 2
```

The build stores entries separately in `entries.json`. Loading the compiled pipeline leaves its tables empty. Neither command contacts a switch.

## Change the miss policy

In `switch.py` replace `return drop()` with `return send(1)` and save the file. Leave `strict.py` alone.

```sh
p4py simulate switch.py --entries ports.json < frames.txt
```

| Destination | Empty table, original | One entry, original | One entry, edited |
| --- | --- | --- | --- |
| Ends in 01 | Drop | Send to 2 | Send to 2 |
| Ends in 03 | Drop | Drop | Send to 1 |

All sends preserve the input bytes. To reproduce the comparison on the target, put the [pinned tools](verification.md) on your PATH and compile both policies.

```sh
p4py build strict.py --entries ports.json -o build/strict --verify
p4py build switch.py --entries ports.json -o build/fallback --verify
```

Each successful report now shows `"verified": true` and each directory has a BMv2 `program.json`. The [target tests](../tests/target.py) run these commands, load each pipeline and entry into a fresh isolated switch, and compare the ports and full frames.

## Read a diagnostic

Try this separate file as `bad.py`.

```python
from p4py import run, send


def receive(packet):
    return send(packet.ipv4.ttl)


if __name__ == "__main__":
    run(receive)
```

```sh
p4py check bad.py
```

This command should exit 1 and print E201 on stderr at line 5. Even a valid Ethernet frame may contain something other than IPv4. To fix the example, import `drop` and place `if packet.ipv4 is None: return drop()` before the existing return. See [diagnostics](diagnostics.md) for the other codes and [the router](../examples/ipv4_router.py) for an example with TTL checks.
