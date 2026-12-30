"""Translate between Python resources, JSON and simple_switch_CLI data."""
from __future__ import annotations

from dataclasses import asdict
from ipaddress import IPv4Address, IPv4Network, IPv6Address
import json
from pathlib import Path
import re

from .diagnostics import Error, Span
from .ir import Parameter, Plan, Table
from .resources import MAC, Map, PrefixMap, record_fields
from .values import Port
from .widths import UNSIGNED_TYPES, is_unsigned_type

WIDTHS = {MAC: 48, Port: 9, IPv4Address: 32, IPv6Address: 128}
WIDTHS.update({kind: kind.bits for kind in UNSIGNED_TYPES})


def describe(name: str, resource: Map, span: Span) -> Table:
    if resource.capacity > 2**31 - 1:
        raise Error("E301", f"{name}: capacity exceeds the target table size limit", span)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name):
        raise Error("E301", "Use an ASCII resource identifier on this target", span)
    key, value = resource.key_type, resource.value_type
    match = "lpm" if isinstance(resource, PrefixMap) else "exact"
    fields = record_fields(value) or (("value", value),)
    for field, _ in fields:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", field) or field in ("key", "present"):
            raise Error("E301", f"Record field {field!r} conflicts with target metadata", span)
    parameters = tuple(Parameter(n, kind, WIDTHS[kind]) for n, kind in fields)
    return Table(name, "p4py_" + name, match, resource.capacity,
                 Parameter("key", key, WIDTHS[key]), parameters, span)


def schema(plan: Plan) -> list[dict]:
    items = []
    for name, table in sorted(plan.tables.items()):
        items.append({
            "id": name, "kind": table.match, "capacity": table.capacity,
            "table": table.symbol, "action": table.symbol + "_hit",
            "key_type": table.key.kind.__name__, "key_bits": table.key.bits,
            "parameters": [{"name": p.name, "type": p.kind.__name__, "bits": p.bits}
                           for p in table.parameters],
            "action_bits": sum(p.bits for p in table.parameters), "source": asdict(table.span),
        })
    for name, (size, span) in sorted(plan.counters.items()):
        items.append({"id": name, "kind": "counter", "size": size, "unit": "packets",
                      "symbol": "p4py_" + name, "source": asdict(span)})
    return items


def _decode(kind: type, value):
    fields = record_fields(kind)
    if fields:
        if not isinstance(value, dict) or set(value) != {n for n, _ in fields}:
            raise ValueError(f"Expected fields {', '.join(n for n, _ in fields)}")
        obj = object.__new__(kind)
        for name, field_type in fields:
            object.__setattr__(obj, name, _decode(field_type, value[name]))
        return obj
    if kind in (IPv4Address, IPv6Address) and not isinstance(value, str):
        raise ValueError("Expected a textual IP address")
    return kind(value)


def populate(resources: dict[str, Map], entries: dict):
    """Validate the entire batch against a copy before replacing session state."""
    if not isinstance(entries, dict):
        raise ValueError("Expected a JSON object keyed by resource")
    pending = {}
    for name, records in entries.items():
        if name not in resources:
            raise ValueError(f"Unknown resource {name!r}")
        if not isinstance(resources[name], Map):
            raise ValueError(f"{name}: only maps accept entries")
        if not isinstance(records, dict):
            raise ValueError(f"{name}: entries must be a JSON object")
        table = resources[name].clone()
        for key, value in records.items():
            if (table.key_type is Port or is_unsigned_type(table.key_type)) and isinstance(key, str):
                key = int(key, 10)
            decoded = IPv4Network(key) if isinstance(table, PrefixMap) else _decode(table.key_type, key)
            table[decoded] = _decode(table.value_type, value)
        pending[name] = table
    resources.update(pending)


def encoded_entries(plan: Plan, resources: dict[str, Map]) -> list[dict]:
    rows = []
    for name, definition in sorted(plan.tables.items()):
        digits = (definition.key.bits + 3) // 4
        table = resources[name]
        fields = record_fields(table.value_type)
        for key, value in table.items():
            if isinstance(key, IPv4Network):
                encoded = f"0x{int(key.network_address):0{digits}x}/{key.prefixlen}"
            else:
                encoded = f"0x{int(key):0{digits}x}"
            parameters = [int(getattr(value, n)) for n, _ in fields] if fields else [int(value)]
            rows.append({"resource": name, "key": encoded, "parameters": parameters})
    rows.sort(key=lambda row: (row["resource"], row["key"]))
    return rows


def table_commands(directory: str | Path) -> list[str]:
    """Return data-plane initialization commands without contacting a switch."""
    path = Path(directory)
    try:
        schema_file = json.loads((path / "resources.json").read_text(encoding="utf-8"))
        entries = json.loads((path / "entries.json").read_text(encoding="utf-8"))
        if schema_file["version"] != 1 or entries["version"] != 1:
            raise ValueError("Unsupported schema version")
        tables = {r["id"]: r for r in schema_file["resources"]}
        commands = []
        for row in entries["entries"]:
            table = tables[row["resource"]]
            key = row["key"]
            names = [table["table"], table["action"]]
            if not all(re.fullmatch(r"p4py_\w+", name, re.ASCII) for name in names):
                raise ValueError("Invalid symbol")
            address, sep, length = key.partition("/")
            if (not re.fullmatch(r"0x[0-9a-f]+", address)
                    or not 1 <= table["key_bits"] <= 128 or int(address, 16) >= 1 << table["key_bits"]):
                raise ValueError("Invalid encoded key")
            if table["kind"] == "lpm":
                if not re.fullmatch(r"[0-9]+", length) or int(length) > table["key_bits"]:
                    raise ValueError("Invalid prefix length")
            elif sep:
                raise ValueError("Unexpected prefix length")
            parameters = []
            for param, value in zip(table["parameters"], row["parameters"], strict=True):
                if (type(value) is not int or not 1 <= param["bits"] <= 128
                        or not 0 <= value < 1 << param["bits"]):
                    raise ValueError("Invalid action parameter")
                if param["type"] == "Port":
                    Port(value)
                parameters.append(str(value))
            commands.append(" ".join(["table_add", *names, key, "=>", *parameters]))
        return commands
    except (ValueError, TypeError, KeyError, OSError) as exc:
        raise Error("E502", f"Invalid control-plane data: {exc}", Span(path.name)) from None
