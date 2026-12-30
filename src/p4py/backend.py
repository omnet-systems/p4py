"""Deterministic P4₁₆ emission for the BMv2 v1model target."""
from dataclasses import asdict
from textwrap import dedent

from .control import encoded_entries, schema
from .diagnostics import Span
from .headers import LAYERS
from .ir import Branch, Expr, Finish, Lookup, Operation, Plan, Save, Table


def cast(value: Expr, width: int) -> str:
    text = expression(value)
    if value.width != width and value.op != "constant":
        return f"(bit<{width}>)({text})"
    return text


def expression(value: Expr) -> str:
    if value.op == "constant":
        if value.kind is bool:
            return "true" if value.args[0] else "false"
        return str(value.args[0])
    if value.op == "ingress":
        return "standard_metadata.ingress_port"
    if value.op == "valid":
        return f"hdr.{value.args[0]}.isValid()"
    if value.op == "temp":
        return f"meta.edit_{value.args[0]}"
    if value.op == "field":
        return "hdr." + ".".join(value.args)
    if value.op == "present":
        return f"meta.{value.args[0]}_present"
    if value.op == "parameter":
        return "meta." + "_".join(value.args)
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

    def emit(self, text: str, span: Span | None = None, *, indent: int = 0):
        start = len(self.lines) + 1
        for line in dedent(text).strip("\n").splitlines():
            self.lines.append(("    " * indent + line).rstrip())
        self.mappings.append({"start": start, "end": len(self.lines),
                              "source": asdict(span or self.plan.origin)})

    def operations(self, ops: list[Operation], indent: int):
        for op in ops:
            if isinstance(op, Finish):
                if op.port is None:
                    text = "mark_to_drop(standard_metadata);"
                else:
                    text = f"standard_metadata.egress_spec = {cast(op.port, 9)};"
                self.emit(text, op.span, indent=indent)
                for layer, name, value in op.edits:
                    self.emit(f"hdr.{layer}.{name} = {expression(value)};", op.span, indent=indent)
                for layer in sorted({layer for layer, _, _ in op.edits} & self.plan.updates):
                    self.emit(f"meta.dirty_{layer} = true;", op.span, indent=indent)
            elif isinstance(op, Save):
                self.emit(f"{expression(op.target)} = {cast(op.value, op.target.width)};",
                          op.span, indent=indent)
            elif isinstance(op, Branch):
                self.emit(f"if ({expression(op.test)}) {{", op.span, indent=indent)
                self.operations(op.yes, indent + 1)
                self.emit("} else {", op.span, indent=indent)
                self.operations(op.no, indent + 1)
                self.emit("}", op.span, indent=indent)
            elif isinstance(op, Lookup):
                sym = op.table.symbol
                self.emit(f"meta.{sym}_key = {expression(op.key)};", op.span, indent=indent)
                self.emit(f"{sym}.apply();", op.span, indent=indent)
            else:
                raise AssertionError(f"Unknown operation {op!r}")

    def metadata(self):
        self.emit("struct metadata_t {")
        for layer in sorted(self.plan.updates):
            self.emit(f"bool dirty_{layer};", indent=1)
        for i, temp in enumerate(self.plan.temporaries):
            self.emit(f"bit<{temp.width}> edit_{i};", indent=1)
        for table in self.plan.tables.values():
            sym = table.symbol
            self.emit(f"bit<{table.key.bits}> {sym}_key;", table.span, indent=1)
            self.emit(f"bool {sym}_present;", table.span, indent=1)
            for p in table.parameters:
                self.emit(f"bit<{p.bits}> {sym}_{p.name};", table.span, indent=1)
        self.emit("}")

    def table(self, table: Table):
        sym = table.symbol
        parameters = ", ".join(f"bit<{p.bits}> arg_{p.name}" for p in table.parameters)
        self.emit(f'@name(".{sym}_hit") action {sym}_hit({parameters}) {{', table.span, indent=1)
        self.emit(f"meta.{sym}_present = true;", table.span, indent=2)
        for p in table.parameters:
            self.emit(f"meta.{sym}_{p.name} = arg_{p.name};", table.span, indent=2)
        self.emit(f"""
            }}
            action {sym}_miss() {{
                meta.{sym}_present = false;
            }}
            @name(".{sym}") table {sym} {{
                key = {{ meta.{sym}_key : {table.match}; }}
                actions = {{
                    {sym}_hit;
                    @defaultonly {sym}_miss;
                }}
                size = {table.capacity};
                const default_action = {sym}_miss();
            }}
        """, table.span, indent=1)

    def headers(self):
        order = [name for name in LAYERS if name in self.plan.layers]
        for layer in order:
            self.emit(f"header {layer}_t {{")
            for name, field in LAYERS[layer].layout.items():
                self.emit(f"bit<{field.bits}> {name};", indent=1)
            self.emit("}")
        self.emit("struct headers_t {")
        for layer in order:
            self.emit(f"{layer}_t {layer};", indent=1)
        self.emit("}")

    def parser(self):
        self.emit("""
            parser Parse(packet_in input_packet, out headers_t hdr, inout metadata_t meta,
                         inout standard_metadata_t standard_metadata) {
                state start {
                    input_packet.extract(hdr.ethernet);
        """)
        if "ipv4" in self.plan.layers:
            self.emit("""
                transition select(hdr.ethernet.ethertype) {
                    0x0800: parse_ipv4;
                    default: accept;
                }
            """, indent=2)
            self.emit("""
                }
                state parse_ipv4 {
                    input_packet.extract(hdr.ipv4);
                    verify(hdr.ipv4.version == 4 && hdr.ipv4.ihl == 5, error.NoMatch);
                    verify((hdr.ipv4.flags & 1) == 0 && hdr.ipv4.fragment_offset == 0, error.NoMatch);
                    verify(hdr.ipv4.total_length >= 20, error.NoMatch);
                    verify((bit<32>)hdr.ipv4.total_length + 14 <= standard_metadata.packet_length,
                           error.PacketTooShort);
            """, indent=1)
        self.emit("transition accept;", indent=2)
        self.emit("}", indent=1)
        self.emit("}")

    def checksums(self):
        self.emit("control Update(inout headers_t hdr, inout metadata_t meta) {")
        self.emit("apply {", indent=1)
        if "ipv4" in self.plan.updates:
            self.emit("""
                update_checksum(meta.dirty_ipv4 && hdr.ipv4.isValid(),
                    { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.diffserv, hdr.ipv4.total_length,
                      hdr.ipv4.identification, hdr.ipv4.flags, hdr.ipv4.fragment_offset,
                      hdr.ipv4.ttl, hdr.ipv4.protocol, hdr.ipv4.src, hdr.ipv4.dst },
                    hdr.ipv4.checksum, HashAlgorithm.csum16);
            """, indent=2)
        self.emit("}", indent=1)
        self.emit("}")

    def render(self):
        self.emit("#include <core.p4>\n#include <v1model.p4>")
        self.headers()
        self.metadata()
        self.parser()
        self.emit("""
            control Verify(inout headers_t hdr, inout metadata_t meta) {
                apply {}
            }

            control IngressImpl(inout headers_t hdr, inout metadata_t meta,
                                inout standard_metadata_t standard_metadata) {
        """)
        for table in self.plan.tables.values():
            self.table(table)
        self.emit("apply {", indent=1)
        for layer in sorted(self.plan.updates):
            self.emit(f"meta.dirty_{layer} = false;", indent=2)
        self.emit("""
            if (standard_metadata.parser_error != error.NoError) {
                mark_to_drop(standard_metadata);
            } else {
        """, indent=2)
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
        self.checksums()
        self.emit("""
            control Emit(packet_out output_packet, in headers_t hdr) {
                apply {
        """)
        for name in LAYERS:
            if name in self.plan.layers:
                self.emit(f"output_packet.emit(hdr.{name});", indent=2)
        self.emit("""
                }
            }

            V1Switch(Parse(), Verify(), IngressImpl(), EgressImpl(), Update(), Emit()) main;
        """)
        return "\n".join(self.lines) + "\n", {"version": 1, "mappings": self.mappings}


def report(plan: Plan) -> dict:
    paths = [["ethernet"]]
    if "ipv4" in plan.layers:
        paths.append(["ethernet", "ipv4"])
    return {
        "version": 1, "target": "bmv2-v1model", "verified": False,
        "parser": {"paths": paths, "max_bytes": max(sum(LAYERS[p].size() for p in path)
                                                    for path in paths),
                   "profile": "fixed headers, unfragmented IPv4"},
        "checksums": {"verify": [], "update": sorted(plan.updates)},
        "resources": schema(plan), "unsupported": [], "physical_allocation": None,
    }


def artifacts(plan: Plan, resources: dict) -> dict:
    program, mappings = Emitter(plan).render()
    return {"program.p4": program, "source-map.json": mappings, "report.json": report(plan),
            "resources.json": {"version": 1, "resources": schema(plan)},
            "entries.json": {"version": 1, "entries": encoded_entries(plan, resources)}}
