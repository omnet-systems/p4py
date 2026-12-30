"""One trusted construction per process. No live user objects cross this boundary."""
import json
from pathlib import Path
import sys

from .backend import artifacts, report
from .diagnostics import Error
from .runtime import capture


def main():
    source, operation = sys.argv[1:]
    try:
        plan = capture(Path(source)).plan
        result = report(plan) if operation == "check" else artifacts(plan)
        print(json.dumps({"result": result}, sort_keys=True))
    except Error as exc:
        print(json.dumps({"error": {**exc.to_dict(), "status": exc.status}}))


if __name__ == "__main__":
    main()
