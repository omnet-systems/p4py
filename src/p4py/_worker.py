"""One trusted construction per process. No live user objects cross this boundary."""

import hashlib
import json
import sys
from pathlib import Path

from .backend import artifacts, report
from .diagnostics import Error
from .runtime import capture


def main():
    source, operation = sys.argv[1:]
    try:
        config = sys.stdin.read()
        session = capture(Path(source))
        session.install(json.loads(config))
        if operation == "check":
            result = report(session.plan)
        else:
            result = artifacts(session.plan, session.resources)
            result["report.json"]["configuration_sha256"] = hashlib.sha256(
                config.encode()
            ).hexdigest()
        print(json.dumps({"result": result}, sort_keys=True))
    except Error as exc:
        print(json.dumps({"error": {**exc.to_dict(), "status": exc.status}}))


if __name__ == "__main__":
    main()
