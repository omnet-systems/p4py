"""Machine output goes to stdout. Logs and diagnostics go to stderr."""

import argparse
import json
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from .control import load_control_json, table_commands
from .diagnostics import Error, Span
from .runtime import capture, stream


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="p4py", description="Test or compile a trusted Python packet processor."
    )
    try:
        installed = version("p4py")
    except PackageNotFoundError:
        installed = "source checkout"
    parser.add_argument("--version", action="version", version=f"%(prog)s {installed}")
    commands = parser.add_subparsers(dest="command", required=True)
    check_cmd = commands.add_parser("check", help="validate a trusted program")
    check_cmd.add_argument(
        "--syntax-only", action="store_true", help="do not import or execute the file"
    )
    simulate_cmd = commands.add_parser("simulate", help="process one hex frame per input line")
    simulate_cmd.add_argument(
        "--ingress", type=int, default=0, help="input port 0 through 510 (default 0)"
    )
    build_cmd = commands.add_parser("build", help="emit a v1model pipeline and JSON metadata")
    build_cmd.add_argument(
        "-o", "--output", type=Path, required=True, help="dedicated build directory"
    )
    build_cmd.add_argument("--verify", action="store_true", help="also compile with p4c-bm2-ss")
    tables_cmd = commands.add_parser("table-commands", help="print simple_switch_CLI entries")
    tables_cmd.add_argument("directory", type=Path)
    for command in (simulate_cmd, build_cmd):
        command.add_argument("--entries", type=Path, help="JSON file of typed resource entries")
    for command in (check_cmd, simulate_cmd, build_cmd):
        command.add_argument("source", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "table-commands":
            for line in table_commands(args.directory):
                print(line)
            return 0
        if not args.source.is_file():
            raise Error("E502", "Source file not found", Span(args.source.name))
        entries = {}
        if getattr(args, "entries", None):
            try:
                entries = load_control_json(args.entries.read_text(encoding="utf-8"))
                if not isinstance(entries, dict):
                    raise ValueError("Expected a JSON object keyed by resource")
            except (OSError, ValueError, RecursionError) as exc:
                reason = exc.strerror if isinstance(exc, OSError) else str(exc)
                raise Error(
                    "E502", f"Invalid entries file: {reason}", Span(args.entries.name)
                ) from None
        if args.command == "simulate":
            session = capture(args.source.resolve())
            session.install(entries)
            stream(session, args.ingress)
            return 0
        from .compiler import build, check

        if args.command == "check":
            report = check(args.source, syntax_only=args.syntax_only)
        else:
            report = build(args.source, args.output, verify=args.verify, entries=entries)
        print(json.dumps(report, sort_keys=True))
        return 0
    except Error as exc:
        return exc.report()
    except OSError as exc:
        return Error("E502", exc.strerror or "I/O error", Span(args.source.name)).report()
    except Exception as exc:
        print(f"Internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
