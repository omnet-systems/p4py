"""Machine output goes to stdout. Logs and diagnostics go to stderr."""
import argparse
import json
from pathlib import Path
import sys

from .diagnostics import Error, Span
from .runtime import capture, stream


def main() -> int:
    parser = argparse.ArgumentParser(prog="p4py", description="Test or compile a trusted Python packet processor.")
    commands = parser.add_subparsers(dest="command", required=True)
    check_cmd = commands.add_parser("check", help="validate a trusted program")
    check_cmd.add_argument("--syntax-only", action="store_true", help="do not import or execute the file")
    simulate_cmd = commands.add_parser("simulate", help="process one hex frame per input line")
    simulate_cmd.add_argument("--ingress", type=int, default=0)
    build_cmd = commands.add_parser("build", help="emit a v1model pipeline and JSON metadata")
    build_cmd.add_argument("-o", "--output", type=Path, required=True)
    build_cmd.add_argument("--verify", action="store_true", help="also compile with p4c-bm2-ss")
    for command in (check_cmd, simulate_cmd, build_cmd):
        command.add_argument("source", type=Path)
    args = parser.parse_args()
    try:
        if not args.source.is_file():
            raise Error("E502", "Source file not found", Span(args.source.name))
        if args.command == "simulate":
            stream(capture(args.source.resolve()), args.ingress)
            return 0
        from .compiler import build, check
        if args.command == "check":
            report = check(args.source, syntax_only=args.syntax_only)
        else:
            report = build(args.source, args.output, verify=args.verify)
        print(json.dumps(report, sort_keys=True))
        return 0
    except Error as exc:
        return exc.report()
    except OSError as exc:
        return Error("E502", exc.strerror or "I/O error", Span(args.source.name)).report()
    except Exception as exc:
        print(f"Internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
