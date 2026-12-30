"""Translate between Python resources, JSON and simple_switch_CLI data."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from ipaddress import IPv4Address, IPv4Network, IPv6Address
from pathlib import Path

from .diagnostics import Error, Span
from .ir import Parameter, Plan, Table
from .resources import MAC, Map, PrefixMap, record_fields
from .values import Port
from .widths import UNSIGNED_TYPES, is_unsigned_type

WIDTHS = {MAC: 48, Port: 9, IPv4Address: 32, IPv6Address: 128}
WIDTHS.update({kind: kind.bits for kind in UNSIGNED_TYPES})
_BY_NAME = {kind.__name__: bits for kind, bits in WIDTHS.items()}


def load_control_json(text: str):
    """Reject ambiguous objects and non-JSON numeric constants before installation."""

    def unique_object(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError(f"Repeated JSON key {name!r}")
            result[name] = value
        return result

    def invalid_number(token):
        raise ValueError(f"Invalid JSON number {token}")

    return json.loads(text, object_pairs_hook=unique_object, parse_constant=invalid_number)


def describe(name: str, resource: Map, span: Span) -> Table:
    if resource.capacity > 2**31 - 1:
        raise Error("E301", f"{name}: capacity exceeds the target table size limit", span)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name):
        raise Error("E301", "Use an ASCII resource identifier on this target", span)
    key, value = resource.key_type, resource.value_type
    if record_fields(value) and value.__getattribute__ is not object.__getattribute__:
        raise Error("E101", f"{name}: dynamic record field access is unsupported", span)
    match = "lpm" if isinstance(resource, PrefixMap) else "exact"
    fields = record_fields(value) or (("value", value),)
    for field, _ in fields:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", field):
            raise Error("E301", f"Record field {field!r} conflicts with target metadata", span)
    parameters = tuple(Parameter(n, kind, WIDTHS[kind]) for n, kind in fields)
    return Table(
        name,
        "p4py_" + name,
        match,
        resource.capacity,
        Parameter("key", key, WIDTHS[key]),
        parameters,
        span,
    )


def schema(plan: Plan) -> list[dict]:
    items = []
    for name, table in sorted(plan.tables.items()):
        items.append(
            {
                "id": name,
                "kind": table.match,
                "capacity": table.capacity,
                "table": table.symbol,
                "action": table.action,
                "key_type": table.key.kind.__name__,
                "key_bits": table.key.bits,
                "parameters": [
                    {"name": p.name, "type": p.kind.__name__, "bits": p.bits}
                    for p in table.parameters
                ],
                "action_bits": sum(p.bits for p in table.parameters),
                "source": asdict(table.span),
            }
        )
    for name, (size, span) in sorted(plan.counters.items()):
        items.append(
            {
                "id": name,
                "kind": "counter",
                "size": size,
                "unit": "packets",
                "symbol": "p4py_" + name,
                "source": asdict(span),
            }
        )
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
        # An update may replace an existing key. Within the update itself, two
        # spellings of one wire key would make the outcome depend on JSON order.
        supplied = set()
        for key, value in records.items():
            if (table.key_type is Port or is_unsigned_type(table.key_type)) and isinstance(
                key, str
            ):
                key = int(key, 10)
            decoded = (
                IPv4Network(key) if isinstance(table, PrefixMap) else _decode(table.key_type, key)
            )
            if decoded in supplied:
                raise ValueError(f"{name}: repeated table key {decoded} in one batch")
            supplied.add(decoded)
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
            parameters = (
                [int(object.__getattribute__(value, n)) for n, _ in fields]
                if fields
                else [int(value)]
            )
            rows.append({"resource": name, "key": encoded, "parameters": parameters})
    rows.sort(key=lambda row: (row["resource"], row["key"]))
    return rows


def _check_schema(row):
    name = row["id"]
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", name):
        raise ValueError("Invalid resource identifier")
    symbol = "p4py_" + name
    if row["kind"] == "counter":
        if row["symbol"] != symbol or type(row["size"]) is not int or not 0 < row["size"] < 2**31:
            raise ValueError("Invalid counter")
        return
    if (
        row["kind"] not in ("exact", "lpm")
        or row["table"] != symbol
        or row["action"] != "hit_" + symbol
        or type(row["capacity"]) is not int
        or not 0 < row["capacity"] < 2**31
    ):
        raise ValueError("Invalid table declaration")
    if (
        type(row["key_bits"]) is not int
        or _BY_NAME[row["key_type"]] != row["key_bits"]
        or (row["kind"] == "lpm" and row["key_type"] != "IPv4Address")
    ):
        raise ValueError("Invalid key type")
    parameters = row["parameters"]
    if (
        not isinstance(parameters, list)
        or not parameters
        or any(type(p["bits"]) is not int or p["bits"] != _BY_NAME[p["type"]] for p in parameters)
        or sum(p["bits"] for p in parameters) != row["action_bits"]
    ):
        raise ValueError("Invalid action layout")


def _check_key(key, table):
    if not isinstance(key, str):
        raise ValueError("Expected a string key")
    address, sep, prefix = key.partition("/")
    width = table["key_bits"]
    if not re.fullmatch(r"0x[0-9a-f]+", address) or int(address, 16) >= 1 << width:
        raise ValueError("Invalid encoded key")
    value = int(address, 16)
    if table["key_type"] == "Port":
        Port(value)
    if table["kind"] == "lpm":
        if not re.fullmatch(r"[0-9]+", prefix):
            raise ValueError("Invalid prefix length")
        return IPv4Network((value, int(prefix)))
    if sep:
        raise ValueError("Unexpected prefix length")
    return value


def table_commands(directory: str | Path) -> list[str]:
    """Return data-plane initialization commands without contacting a switch."""
    path = Path(directory)
    try:
        schema_file = load_control_json((path / "resources.json").read_text(encoding="utf-8"))
        entries = load_control_json((path / "entries.json").read_text(encoding="utf-8"))
        if any(
            type(obj["version"]) is not int or obj["version"] != 1 for obj in (schema_file, entries)
        ):
            raise ValueError("Unsupported schema version")
        if not isinstance(schema_file["resources"], list) or not isinstance(
            entries["entries"], list
        ):
            raise ValueError("Expected lists of resources and entries")
        tables, seen = {}, {}
        for resource in schema_file["resources"]:
            _check_schema(resource)
            name = resource["id"]
            if name in tables:
                raise ValueError("Repeated resource")
            tables[name], seen[name] = resource, set()
        commands = []
        for row in entries["entries"]:
            table = tables[row["resource"]]
            key = row["key"]
            names = [table["table"], table["action"]]
            typed_key = _check_key(key, table)
            installed = seen[table["id"]]
            if typed_key in installed or len(installed) >= table["capacity"]:
                raise ValueError("Repeated key or table capacity exceeded")
            installed.add(typed_key)
            parameters = []
            for param, value in zip(table["parameters"], row["parameters"], strict=True):
                if type(value) is not int or not 0 <= value < 1 << param["bits"]:
                    raise ValueError("Invalid action parameter")
                if param["type"] == "Port":
                    Port(value)
                parameters.append(str(value))
            commands.append(" ".join(["table_add", *names, key, "=>", *parameters]))
        return commands
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) else str(exc)
        raise Error("E502", f"Invalid control-plane data: {reason}", Span(path.name)) from None
