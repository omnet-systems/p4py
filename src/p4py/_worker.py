"""One trusted construction per process. No live user objects cross this boundary."""

import hashlib
import json
import sys
from pathlib import Path

from .backend import artifacts, report
from .control import load_control_json
from .diagnostics import Error, Span
from .runtime import capture


def main():
    source, operation = sys.argv[1:]
    try:
        try:
            entries = load_control_json(sys.stdin.read())
        except (ValueError, RecursionError) as exc:
            raise Error("E102", f"Invalid entries: {exc}", Span(Path(source).name)) from None
        session = capture(Path(source))
        session.install(entries)
        if operation == "check":
            result = report(session.plan)
        else:
            result = artifacts(session.plan, session.resources)
            config = json.dumps(entries, sort_keys=True)
            result["report.json"]["configuration_sha256"] = hashlib.sha256(
                config.encode()
            ).hexdigest()
        print(json.dumps({"result": result}, sort_keys=True))
    except Error as exc:
        print(json.dumps({"error": {**exc.to_dict(), "status": exc.status}}))


if __name__ == "__main__":
    main()
