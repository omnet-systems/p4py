"""Deterministic P4₁₆ emission for the BMv2 v1model target."""
from dataclasses import asdict
from textwrap import dedent

from .diagnostics import Span
from .ir import Branch, Expr, Finish, Operation, Plan


def expression(value: Expr) -> str:
    if value.op == "constant":
        if value.kind is bool:
            return "true" if value.args[0] else "false"
        return str(value.args[0])
    if value.op == "ingress":
        return "standard_metadata.ingress_port"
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
            else:
                raise AssertionError(f"Unknown operation {op!r}")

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
            struct metadata_t {}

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
                apply {
                    if (standard_metadata.parser_error != error.NoError) {
                        mark_to_drop(standard_metadata);
                    } else {
        """)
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
        "resources": [], "unsupported": [], "physical_allocation": None,
    }


def artifacts(plan: Plan) -> dict:
    program, mappings = Emitter(plan).render()
    return {"program.p4": program, "source-map.json": mappings, "report.json": report(plan),
            "resources.json": {"version": 1, "resources": []},
            "entries.json": {"version": 1, "entries": []}}
