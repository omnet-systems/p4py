# Python library

| Symbol | Contract |
| --- | --- |
| run(fn) | Register a single synchronous packet function. Capture it for compilation or simulate locally. |
| send(port), drop() | Construct immutable decisions. The outer return selects the outcome. |
| MAC(text), Port | Validate six hex octets and target port values respectively. Integer literals are contextual ports. |
| `Map[K,V](capacity=n)` | Exact lookup with positive fixed capacity. Unpopulated keys miss. |
| PrefixMap[IPv4Address,V] | Longest matching IPv4Network wins, including /0. Look up by address. |
| resource.get(key) | One lookup per evaluation. Return an optional copy. None is reserved for misses. |
| `Counter(size=n)` | Fixed packet counters. `count(index)` requires a proven index. Read with `read(index)` or `values()` outside packet processing. |
| `VLAN(vid=n)` | Tag with priority and drop eligibility zero by default. `priority` and `dei` may also be supplied. |
| `protocol`, `bind` | Declare a custom layout and register a direct Ethernet transition. |
| `u1` through `u128` | Construct an unsigned scalar or declare a field width. Invalid values raise an error. Arithmetic widens to Python integers. |
| `Session(fn)` | Validate a callback, freeze reachable configuration and clone its resources for local execution. |
| `Frame(data, ingress=0)` | Immutable bytes and input port, without preamble or FCS. |
| `check(path)`, `build(path, output)` | Validate a trusted program or publish a set of artifacts to a local directory. Both return a report. |
| `table_commands(directory)` | Return simple_switch_CLI commands for a build after validating the schema and entries. |

Use Python dataclasses for records and ipaddress for network membership. Validate constants during construction. Defer ternary priority rules, mutable registers and atomic read-modify-write until a target-specific concurrency contract exists.

## Populating resources

Construction and test setup may assign entries with resource[key] = value. Replacing the same key consumes no extra slot. Reject excess entries, invalid types and out-of-range values before simulation or deployment. Packet callbacks cannot assign entries. Emit initial entries separately from the pipeline, with stable resource identifiers, key encodings and action parameters. Loading a pipeline alone does not install those entries.

Supply each table key once per batch. For example, `aa:00:00:00:00:01` and `AA:00:00:00:00:01` identify the same MAC address. A batch containing both is ambiguous, so simulation and compilation reject the entire batch. A later call to `session.install` may replace an earlier entry using either spelling.

One named module binding identifies each public resource in the first release. Distinct declarations must remain distinct. Aliases reference the same table. Reject ambiguous exports. Each session starts from a fresh copy of construction state. Counter reads belong to tests and management. Never promise a cross-packet order beyond the selected target.

## Simulate from a Python test

This example assumes the [tutorial](tutorial.md) file `switch.py` is in your current directory. Its main guard prevents simulation during import.

```python
from p4py import Session
from switch import receive

session = Session(receive)
frame = bytes.fromhex("02000000000102000000000288b5") + bytes(46)
assert session.process(frame).port is None
session.install({"ports": {"02:00:00:00:00:01": 0}})
sent = session.process(frame, ingress=1)
assert sent.port == 0 and sent.frame == frame
assert Session(receive).process(frame).port is None
```

`session.install(entries)` validates a batch before changing any table. The keys are resource names. Use textual MACs and IP addresses, IPv4 prefixes in CIDR notation, or decimal strings for integer keys. Each value is a scalar or a JSON object containing all record fields. For [ipv4_router.py](../examples/ipv4_router.py) an entry looks like this.

```json
{
  "routes": {
    "192.0.2.0/24": {
      "port": 2,
      "src": "02:00:00:00:00:10",
      "next_hop": "02:00:00:00:00:20"
    }
  }
}
```

Read a session's counter state using the corresponding name, for example `session.resources["traffic"].values()` in [telemetry.py](../examples/telemetry.py). Creating a new session resets the state to its construction snapshot.

## Declare a custom header

Use the field annotations to describe network bit order and bind the discriminator at construction time in the program module. The class name becomes a snake_case packet attribute.

```python
from p4py import Ethernet, bind, drop, protocol, run, send, u3, u5, u16


@protocol
class Trace:
    priority: u3
    path: u5
    count: u16


bind(Ethernet, Trace, ethertype=0x88B5)


def receive(packet):
    trace = packet.trace
    if trace is None or trace.count == 65535:
        return drop()
    trace.count += 1
    return send(trace.path)


if __name__ == "__main__":
    run(receive)
```

The count guard proves the increment fits 16 bits. The 5-bit path is already a valid port. The [packet model](packet-model.md) describes structural edits, and the [compatibility guide](compatibility.md) lists the supported protocol profiles.
