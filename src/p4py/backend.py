"""Deterministic P4₁₆ emission for the BMv2 v1model target."""

import re
from dataclasses import asdict
from textwrap import dedent

from . import v1model
from .control import encoded_entries, schema
from .diagnostics import Span
from .ir import (
    Branch,
    Count,
    Expr,
    Finish,
    Lookup,
    Operation,
    Plan,
    Save,
    Table,
    TagEdit,
    checksum_updates,
)


def cast(value: Expr, width: int) -> str:
    text = expression(value)
    if value.width != width and value.op != "constant":
        return f"(bit<{width}>)({text})"
    return text


def parameter_name(symbol: str, field: str) -> str:
    # The length distinguishes a.b_c and a_b.c without constraining Python names.
    return f"arg_{len(symbol)}_{symbol}_{field}"


def expression(value: Expr) -> str:
    if value.op == "constant":
        if value.kind is bool:
            return "true" if value.args[0] else "false"
        return str(value.args[0])
    if value.op == "ingress":
        return "standard_metadata.ingress_port"
    if value.op == "cast":
        return f"(bit<{value.width}>)({expression(value.args[0])})"
    if value.op == "valid":
        return f"hdr.{v1model.header_name(value.args[0])}.isValid()"
    if value.op == "temp":
        return f"meta.edit_{value.args[0]}"
    if value.op == "field":
        layer, name = value.args
        return f"hdr.{v1model.header_name(layer)}.{v1model.field_name(layer, name)}"
    if value.op == "network":
        address, mask, network = value.args
        return f"(({expression(address)} & {address.width}w0x{mask:x}) == {address.width}w0x{network:x})"
    if value.op == "one_of":
        item, choices = value.args
        return "(" + " || ".join(f"{expression(item)} == {expression(v)}" for v in choices) + ")"
    if value.op == "present":
        return f"meta.{value.args[0]}_present"
    if value.op == "parameter":
        return "meta." + parameter_name(*value.args)
    if value.op == "not":
        return f"!({expression(value.args[0])})"
    left, right = value.args
    width = max(value.width, left.width, right.width)
    return f"({cast(left, width)} {value.op} {cast(right, width)})"


class Emitter:
    def __init__(self, plan: Plan):
        self.plan = plan
        self.lines: list[str] = []
        self.mappings: list[dict] = []
        self.symbol = "preamble"

    def emit(self, text: str, span: Span | None = None, *, indent: int = 0):
        for line in dedent(text).strip("\n").splitlines():
            declaration = re.match(r"(?:header|struct|parser|control) (\w+)", line)
            if declaration:
                self.symbol = declaration[1]
            if line.startswith("V1Switch("):
                self.symbol = "main"
            self.lines.append(("    " * indent + line).rstrip())
            n = len(self.lines)
            item = {
                "start": n,
                "end": n,
                "source": asdict(span or Span("program.p4", n, 1, n, len(self.lines[-1]) + 1)),
            }
            if span is None:
                item["symbol"] = self.symbol
            self.mappings.append(item)

    def operations(self, ops: list[Operation], indent: int):
        for op in ops:
            if isinstance(op, Finish):
                if op.port is None:
                    text = "mark_to_drop(standard_metadata);"
                else:
                    text = f"standard_metadata.egress_spec = {cast(op.port, 9)};"
                self.emit(text, op.span, indent=indent)
                if op.tag_edit is not None:
                    self.operations([op.tag_edit], indent)
                for layer, name, value in op.edits:
                    field = v1model.field_name(layer, name)
                    self.emit(
                        f"hdr.{v1model.header_name(layer)}.{field} = {expression(value)};",
                        op.span,
                        indent=indent,
                    )
                for layer in sorted(checksum_updates(op.edits)):
                    self.emit(f"meta.dirty_{layer} = true;", op.span, indent=indent)
            elif isinstance(op, Count):
                self.emit(f"{op.symbol}.count({cast(op.index, 32)});", op.span, indent=indent)
            elif isinstance(op, TagEdit):
                if op.fields is None:
                    self.emit(
                        """
                        hdr.ethernet.ethertype = hdr.vlan.ethertype;
                        hdr.vlan = hdr.vlan2;
                        hdr.vlan2.setInvalid();
                    """,
                        op.span,
                        indent=indent,
                    )
                else:
                    priority, dei, vid = op.fields
                    self.emit(
                        f"""
                        hdr.vlan.setValid();
                        hdr.vlan.priority = {cast(priority, 3)};
                        hdr.vlan.dei = {cast(dei, 1)};
                        hdr.vlan.vid = {cast(vid, 12)};
                        hdr.vlan.ethertype = hdr.ethernet.ethertype;
                        hdr.ethernet.ethertype = 0x8100;
                    """,
                        op.span,
                        indent=indent,
                    )
            elif isinstance(op, Save):
                self.emit(
                    f"{expression(op.target)} = {cast(op.value, op.target.width)};",
                    op.span,
                    indent=indent,
                )
            elif isinstance(op, Branch):
                self.emit(f"if ({expression(op.test)}) {{", op.span, indent=indent)
                self.operations(op.yes, indent + 1)
                self.emit("} else {", op.span, indent=indent)
                self.operations(op.no, indent + 1)
                self.emit("}", op.span, indent=indent)
            elif isinstance(op, Lookup):
                sym = op.table.symbol
                self.emit(
                    f"meta.{sym}_key = {cast(op.key, op.table.key.bits)};", op.span, indent=indent
                )
                self.emit(f"{sym}.apply();", op.span, indent=indent)
            else:
                raise AssertionError(f"Unknown operation {op!r}")

    def metadata(self):
        self.emit("struct metadata_t {")
        if "vlan" in self.plan.layers and self.plan.layers & {"ipv4", "ipv6"}:
            self.emit("bit<32> link_size;", indent=1)
        if self.plan.layers & {"tcp", "udp", "icmpv4", "icmpv6"}:
            self.emit("bit<16> l4_length;", indent=1)
        for layer in sorted(self.plan.updates):
            self.emit(f"bool dirty_{layer};", indent=1)
        for i, temp in enumerate(self.plan.temporaries):
            self.emit(f"bit<{temp.width}> edit_{i};", indent=1)
        for table in self.plan.tables.values():
            sym = table.symbol
            self.emit(f"bit<{table.key.bits}> {sym}_key;", table.span, indent=1)
            self.emit(f"bool {sym}_present;", table.span, indent=1)
            for p in table.parameters:
                self.emit(f"bit<{p.bits}> {parameter_name(sym, p.name)};", table.span, indent=1)
        self.emit("}")

    def table(self, table: Table):
        sym = table.symbol
        parameters = ", ".join(f"bit<{p.bits}> arg_{p.name}" for p in table.parameters)
        self.emit(
            f'@name(".{table.action}") action {table.action}({parameters}) {{', table.span, indent=1
        )
        self.emit(f"meta.{sym}_present = true;", table.span, indent=2)
        for p in table.parameters:
            self.emit(f"meta.{parameter_name(sym, p.name)} = arg_{p.name};", table.span, indent=2)
        self.emit(
            f"""
            }}
            action miss_{sym}() {{
                meta.{sym}_present = false;
            }}
            @name(".{sym}") table {sym} {{
                key = {{ meta.{sym}_key : {table.match}; }}
                actions = {{
                    {table.action};
                    @defaultonly miss_{sym};
                }}
                size = {table.capacity};
                const default_action = miss_{sym}();
            }}
        """,
            table.span,
            indent=1,
        )

    def headers(self):
        order = [name for name in self.plan.layouts if name in self.plan.layers]
        for layer in order:
            if layer == "vlan2":
                continue  # Both instances must use the same nominal header type.
            self.emit(f"header {v1model.header_name(layer)}_t {{")
            for name, field in self.plan.layouts[layer].layout.items():
                self.emit(f"bit<{field.bits}> {v1model.field_name(layer, name)};", indent=1)
            self.emit("}")
        if "tcp" in self.plan.updates:
            self.emit(f"header tcp_data_t {{ varbit<{v1model.MAX_TCP_DATA * 8}> data; }}")
            order.append("tcp_data")
        self.emit("struct headers_t {")
        for layer in order:
            kind = "vlan" if layer == "vlan2" else layer
            self.emit(f"{v1model.header_name(kind)}_t {v1model.header_name(layer)};", indent=1)
        self.emit("}")

    def render(self):
        self.emit("#include <core.p4>\n#include <v1model.p4>")
        self.headers()
        self.metadata()
        v1model.parser(self.plan, self.emit)
        self.emit("""
            control Verify(inout headers_t hdr, inout metadata_t meta) {
                apply {}
            }

            control IngressImpl(inout headers_t hdr, inout metadata_t meta,
                                inout standard_metadata_t standard_metadata) {
        """)
        for name, (size, span) in self.plan.counters.items():
            self.emit(
                f'@name(".p4py_{name}") counter({size}, CounterType.packets) p4py_{name};',
                span,
                indent=1,
            )
        for table in self.plan.tables.values():
            self.table(table)
        self.emit("apply {", indent=1)
        for layer in sorted(self.plan.updates):
            self.emit(f"meta.dirty_{layer} = false;", indent=2)
        self.emit(
            """
            if (standard_metadata.parser_error != error.NoError) {
                mark_to_drop(standard_metadata);
            } else {
        """,
            indent=2,
        )
        self.operations(self.plan.operations, 3)
        self.emit("""
                    }
                }
            }

            control EgressImpl(inout headers_t hdr, inout metadata_t meta,
                               inout standard_metadata_t standard_metadata) {
                apply {}
            }

        """)
        v1model.checksums(self.plan, self.emit)
        self.emit("""
            control Emit(packet_out output_packet, in headers_t hdr) {
                apply {
        """)
        for name in self.plan.layouts:
            if name in self.plan.layers:
                self.emit(f"output_packet.emit(hdr.{v1model.header_name(name)});", indent=2)
        if "tcp" in self.plan.updates:
            self.emit("output_packet.emit(hdr.tcp_data);", indent=2)
        self.emit("""
                }
            }

            V1Switch(Parse(), Verify(), IngressImpl(), EgressImpl(), Update(), Emit()) main;
        """)
        return "\n".join(self.lines) + "\n", {"version": 1, "mappings": self.mappings}


def report(plan: Plan) -> dict:
    return {
        "version": 1,
        "target": "bmv2-v1model",
        "verified": False,
        "parser": v1model.parser_report(plan),
        "checksums": {"verify": [], "update": sorted(plan.updates)},
        "resources": schema(plan),
        "unsupported": [],
        "physical_allocation": None,
    }


def artifacts(plan: Plan, resources: dict) -> dict:
    program, mappings = Emitter(plan).render()
    return {
        "program.p4": program,
        "source-map.json": mappings,
        "report.json": report(plan),
        "resources.json": {"version": 1, "resources": schema(plan)},
        "entries.json": {"version": 1, "entries": encoded_entries(plan, resources)},
    }
