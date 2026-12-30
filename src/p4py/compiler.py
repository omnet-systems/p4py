"""Public trusted-file compiler, staged artifact publication and target checks."""

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .diagnostics import Error, Span
from .source import check_registration


def _worker(path: Path, operation: str, entries: dict | None = None) -> dict:
    try:
        config = json.dumps(entries if entries is not None else {}, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise Error("E102", f"Invalid entries: {exc}", Span(path.name)) from None
    process = subprocess.run(
        [sys.executable, "-m", "p4py._worker", str(path.resolve()), operation],
        capture_output=True,
        text=True,
        input=config,
    )
    if process.stderr:
        sys.stderr.write(process.stderr)
    if process.returncode:
        raise Error(
            "E900", f"Worker exited with status {process.returncode}", Span(path.name), status=3
        )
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
    symbol = ""
    if location:
        for item in mappings["mappings"]:
            if item["start"] <= line <= item["end"]:
                if "symbol" in item:
                    symbol = f" in generated {item['symbol']}"
                else:
                    span = Span(**item["source"])
                break
    return Error(
        "E401",
        f"p4c-bm2-ss rejected program.p4{symbol} (exit {returncode})",
        span,
        related=message.strip(),
    )


def verify_target(stage: Path, mappings: dict) -> dict:
    """Compile relative to the stage so that generated file names are portable."""
    tool = shutil.which("p4c-bm2-ss")
    if not tool:
        raise Error(
            "E501",
            "p4c-bm2-ss is missing",
            Span("program.p4"),
            "Install p4c for BMv2 and add its bin directory to PATH.",
        )
    try:
        version = subprocess.run([tool, "--version"], text=True, capture_output=True, timeout=10)
        if version.returncode or not (version.stdout + version.stderr).strip():
            raise Error(
                "E501", "Cannot query the p4c version", Span("program.p4"), related=version.stderr
            )
        result = subprocess.run(
            [str(Path(tool).resolve()), "--std", "p4-16", "-o", "program.json", "program.p4"],
            cwd=stage,
            text=True,
            capture_output=True,
            timeout=90,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Error("E501", f"Unable to run p4c: {exc}", Span("program.p4")) from None
    if result.returncode:
        raise _target_error(result.stderr + result.stdout, mappings, result.returncode)
    try:
        output = stage / "program.json"
        if output.is_symlink() or not output.is_file():
            raise ValueError("Missing regular program.json")
        data = json.loads(output.read_bytes())
        for key in ("parsers", "pipelines", "deparsers"):
            if (
                not isinstance(data[key], list)
                or not data[key]
                or not all(isinstance(item["name"], str) for item in data[key])
            ):
                raise ValueError(f"Missing {key}")
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as exc:
        raise Error(
            "E501",
            "p4c-bm2-ss did not produce a BMv2 pipeline",
            Span("program.json"),
            related=f"{exc}\n{result.stderr}{result.stdout}".strip(),
        ) from None
    sys.stderr.write(result.stdout + result.stderr)
    version_text = (version.stdout + version.stderr).strip().splitlines()
    return {"name": "p4c-bm2-ss", "version": version_text[-1], "exit_code": result.returncode}


def _json_bytes(value) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def _manifest(directory: Path) -> dict[str, str]:
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in directory.iterdir()
        if p.name != "report.json"
    }


def _managed(out: Path) -> bool:
    """An empty directory or an intact previous build can be replaced."""
    files = list(out.iterdir())
    if not files:
        return True
    if any(p.is_symlink() or not p.is_file() for p in files):
        return False
    required = {"resources.json", "entries.json", "report.json", "source-map.json", "program.p4"}
    names = {p.name for p in files}
    if names not in (required, required | {"program.json"}):
        return False
    try:
        data = (out / "report.json").read_bytes()
        previous = json.loads(data)
        if not isinstance(previous, dict) or data != _json_bytes(previous):
            return False
        digest = previous.pop("build_sha256", None)
        return digest == hashlib.sha256(_json_bytes(previous)).hexdigest() and previous.get(
            "artifacts_sha256"
        ) == _manifest(out)
    except (ValueError, RecursionError):
        return False


def _publish(stage: Path, out: Path):
    """Swap only managed artifact directories. Roll back on a failed rename."""
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise Error("E502", "Choose a dedicated output directory", Span(out.name))
    backup = stage.parent / "previous"
    if out.exists():
        if not _managed(out):
            raise Error(
                "E502",
                "Output contains unrelated or changed files",
                Span(out.name),
                "Choose an empty directory or keep the original generated files intact.",
            )
        out.rename(backup)
    try:
        stage.rename(out)
    except OSError:
        if backup.exists():
            backup.rename(out)
        raise


def build(
    source: str | Path, output: str | Path, *, verify: bool = False, entries: dict | None = None
) -> dict:
    """Publish a complete artifact set only when all requested stages succeed."""
    files = _worker(Path(source), "build", entries)
    out = Path(output).absolute()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".p4py-") as tmp:
        stage = Path(tmp) / "staged"
        stage.mkdir()
        (stage / "program.p4").write_text(files.pop("program.p4"), encoding="utf-8")
        report = files.pop("report.json")
        if verify:
            report["compiler"] = verify_target(stage, files["source-map.json"])
            report["verified"] = True
        for name, data in files.items():
            (stage / name).write_bytes(_json_bytes(data))
        report["artifacts_sha256"] = _manifest(stage)
        report["build_sha256"] = hashlib.sha256(_json_bytes(report)).hexdigest()
        (stage / "report.json").write_bytes(_json_bytes(report))
        _publish(stage, out)
    return report
