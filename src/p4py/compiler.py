"""Public trusted-file compiler, staged artifact publication and target checks."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from .diagnostics import Error, Span
from .source import check_registration


def _worker(path: Path, operation: str, entries: dict | None = None) -> dict:
    process = subprocess.run([sys.executable, "-m", "p4py._worker", str(path.resolve()), operation],
                             capture_output=True, text=True,
                             input=json.dumps(entries if entries is not None else {}, sort_keys=True))
    if process.stderr:
        sys.stderr.write(process.stderr)
    if process.returncode:
        raise Error("E900", f"Worker exited with status {process.returncode}", Span(path.name),
                    status=3)
    try:
        reply = json.loads(process.stdout)
    except ValueError:
        raise Error("E900", "Invalid compiler worker output", Span(path.name), status=3) from None
    if "error" in reply:
        raise Error.from_dict(reply["error"])
    return reply["result"]


def check(source: str | Path, *, syntax_only: bool = False) -> dict:
    """Validate a trusted source, or inspect only its syntax and registration."""
    path = Path(source)
    if syntax_only:
        check_registration(path)
        return {"version": 1, "syntax_only": True}
    return _worker(path, "check")


def _target_error(message: str, mappings: dict, returncode: int) -> Error:
    location = re.search(r"program\.p4(?:\(|:)(\d+)", message)
    line = int(location[1]) if location else 1
    span = Span("program.p4", line, 1, line, 1)
    if location:
        for item in mappings["mappings"]:
            if item["start"] <= line <= item["end"]:
                span = Span(**item["source"])
                break
    return Error("E401", f"p4c-bm2-ss rejected program.p4 (exit {returncode})", span,
                 related=message.strip())


def verify_target(stage: Path, mappings: dict) -> dict:
    """Compile relative to the stage so that generated file names are portable."""
    tool = shutil.which("p4c-bm2-ss")
    if not tool:
        raise Error("E501", "p4c-bm2-ss is missing", Span("program.p4"),
                    "Install p4c for BMv2 and add its bin directory to PATH.")
    try:
        version = subprocess.run([tool, "--version"], text=True, capture_output=True, timeout=10)
        if version.returncode:
            raise Error("E501", "Cannot query the p4c version", Span("program.p4"),
                        related=version.stderr)
        result = subprocess.run([str(Path(tool).resolve()), "--std", "p4-16", "-o", "program.json",
                                 "program.p4"], cwd=stage, text=True, capture_output=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Error("E501", f"Unable to run p4c: {exc}", Span("program.p4")) from None
    if result.returncode or not (stage / "program.json").is_file():
        raise _target_error(result.stderr + result.stdout, mappings, result.returncode)
    if result.stderr:
        sys.stderr.write(result.stderr)
    version_text = (version.stdout + version.stderr).strip().splitlines()
    return {"name": "p4c-bm2-ss", "version": version_text[-1], "exit_code": result.returncode}


def _publish(stage: Path, out: Path):
    """Swap only managed artifact directories. Roll back on a failed rename."""
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise Error("E502", "Choose a dedicated output directory", Span(out.name))
    backup = stage.parent / "previous"
    if out.exists():
        known = {"resources.json", "entries.json", "report.json", "source-map.json",
                 "program.p4", "program.json"}
        if any(p.name not in known or not p.is_file() or p.is_symlink() for p in out.iterdir()):
            raise Error("E502", "Output contains unrelated files", Span(out.name))
        out.rename(backup)
    try:
        stage.rename(out)
    except OSError:
        if backup.exists():
            backup.rename(out)
        raise


def build(source: str | Path, output: str | Path, *, verify: bool = False,
          entries: dict | None = None) -> dict:
    """Publish a complete artifact set only when all requested stages succeed."""
    files = _worker(Path(source), "build", entries)
    out = Path(output).absolute()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".p4py-") as tmp:
        stage = Path(tmp) / "staged"
        stage.mkdir()
        (stage / "program.p4").write_text(files.pop("program.p4"), encoding="utf-8")
        report = files["report.json"]
        if verify:
            report["compiler"] = verify_target(stage, files["source-map.json"])
            report["verified"] = True
        for name, data in files.items():
            (stage / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
        _publish(stage, out)
    return report
