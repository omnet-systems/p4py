"""Deterministic P4₁₆ emission for the BMv2 v1model target."""
from dataclasses import asdict
from textwrap import dedent

from .control import encoded_entries, schema
from .diagnostics import Span
from .ir import Branch, Expr, Finish, Lookup, Operation, Plan, Table


def expression(value: Expr) -> str:
    if value.op == "constant":
        if value.kind is bool:
            return "true" if value.args[0] else "false"
        return str(value.args[0])
    if value.op == "ingress":
        return "standard_metadata.ingress_port"
    if value.op == "field":
        return "hdr." + ".".join(value.args)
    if value.op == "present":
        return f"meta.{value.args[0]}_present"
    if value.op == "parameter":
        return "meta." + "_".join(value.args)
    if value.op == "not":
        return f"!({expression(value.args[0])})"
    left, right = value.args
    return f"({expression(left)} {value.op} {expression(right)})"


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
                    text = f"standard_metadata.egress_spec = {expression(op.port)};"
                self.emit(text, op.span, indent=indent)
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

    def render(self):
        self.emit("""
            #include <core.p4>
            #include <v1model.p4>

            header ethernet_t {
                bit<48> dst;
                bit<48> src;
                bit<16> ethertype;
            }
            struct headers_t {
                ethernet_t ethernet;
            }
        """)
        self.metadata()
        self.emit("""
            parser Parse(packet_in input_packet, out headers_t hdr, inout metadata_t meta,
                         inout standard_metadata_t standard_metadata) {
                state start {
                    input_packet.extract(hdr.ethernet);
                    transition accept;
                }
            }

            control Verify(inout headers_t hdr, inout metadata_t meta) {
                apply {}
            }

            control IngressImpl(inout headers_t hdr, inout metadata_t meta,
                                inout standard_metadata_t standard_metadata) {
        """)
        for table in self.plan.tables.values():
            self.table(table)
        self.emit("""
            apply {
                if (standard_metadata.parser_error != error.NoError) {
                    mark_to_drop(standard_metadata);
                } else {
        """, indent=1)
        self.operations(self.plan.operations, 3)
        self.emit("""
                    }
                }
            }

            control EgressImpl(inout headers_t hdr, inout metadata_t meta,
                               inout standard_metadata_t standard_metadata) {
                apply {}
            }

            control Update(inout headers_t hdr, inout metadata_t meta) {
                apply {}
            }

            control Emit(packet_out output_packet, in headers_t hdr) {
                apply {
                    output_packet.emit(hdr.ethernet);
                }
            }

            V1Switch(Parse(), Verify(), IngressImpl(), EgressImpl(), Update(), Emit()) main;
        """)
        return "\n".join(self.lines) + "\n", {"version": 1, "mappings": self.mappings}


def report(plan: Plan) -> dict:
    return {
        "version": 1, "target": "bmv2-v1model", "verified": False,
        "parser": {"paths": [["ethernet"]], "max_bytes": 14},
        "checksums": {"verify": [], "update": []},
        "resources": schema(plan), "unsupported": [], "physical_allocation": None,
    }


def artifacts(plan: Plan, resources: dict) -> dict:
    program, mappings = Emitter(plan).render()
    return {"program.p4": program, "source-map.json": mappings, "report.json": report(plan),
            "resources.json": {"version": 1, "resources": schema(plan)},
            "entries.json": {"version": 1, "entries": encoded_entries(plan, resources)}}
