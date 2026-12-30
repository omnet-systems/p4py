"""Offline release gate. Run against this checkout's own trusted distributions."""

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
VERSION = PROJECT["version"]
PRODUCT = f"p4py-{VERSION}"
MATRIX = ("3.11", "3.12", "3.13", "3.14")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def validate_files(wheel: Path, sdist: Path, work: Path):
    """Copy only test inputs from the sdist. Never put src on the test path."""
    patterns = (
        "*.md",
        "LICENSE",
        "pyproject.toml",
        "MANIFEST.in",
        "src/p4py/*.py",
        "docs/*.md",
        "examples/*.md",
        "examples/*.py",
        "tests/*.py",
        "tests/vectors.json",
        "tools/*.sh",
        "tools/*.py",
        "tools/*.sha256",
        "tools/*.txt",
    )
    with tarfile.open(sdist, "r:gz") as archive:
        for file in sorted(p for glob in patterns for p in ROOT.glob(glob)):
            name = file.relative_to(ROOT)
            try:
                item = archive.getmember(f"{PRODUCT}/{name.as_posix()}")
            except KeyError:
                raise SystemExit(f"Missing from sdist: {name}") from None
            require(item.isfile(), f"Expected a regular file for {name}")
            data = archive.extractfile(item).read()
            require(file.read_bytes() == data, f"Stale sdist file: {name}")
            if name.parts[0] != "src":
                dst = work / name
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
    with zipfile.ZipFile(wheel) as archive:
        require(archive.testzip() is None, "Corrupt wheel")
        info = f"{PRODUCT}.dist-info"
        meta = BytesParser().parsebytes(archive.read(f"{info}/METADATA"))
        require(meta["Name"] == "p4py" and meta["Version"] == VERSION, "Wrong distribution")
        require(
            meta["Requires-Python"] == ">=3.11" and not meta["Requires-Dist"],
            "Unexpected Python version or runtime dependencies",
        )
        require(
            meta["License-Expression"] == "Apache-2.0"
            and archive.read(f"{info}/licenses/LICENSE") == (work / "LICENSE").read_bytes(),
            "License mismatch",
        )
        modules = {f"p4py/{p.name}": p for p in (ROOT / "src/p4py").glob("*.py")}
        payload = {n for n in archive.namelist() if not n.startswith(info + "/")}
        require(payload == modules.keys(), f"Unexpected wheel contents: {payload ^ modules.keys()}")
        for name, file in modules.items():
            require(archive.read(name) == file.read_bytes(), f"Stale wheel module: {name}")


def installed_tests(python: str, wheel: Path, work: Path):
    env = os.environ.copy()
    for var in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "PYTHONOPTIMIZE", "PYTHONINSPECT"):
        env.pop(var, None)
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["UV_OFFLINE"] = "1"
    env["UV_LINK_MODE"] = "copy"

    def run(*command):
        proc = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True)
        print(proc.stdout, proc.stderr, sep="", end="", file=sys.stderr, flush=True)
        require(proc.returncode == 0, f"Command failed with status {proc.returncode}: {command[0]}")
        return proc.stdout + proc.stderr

    folder = work / f"venv-{python}"
    run("uv", "venv", "--no-project", "--python", python, folder)
    exe = folder / "bin/python"
    run("uv", "pip", "install", "--python", exe, "--no-index", "--no-deps", wheel)
    env["PATH"] = str(exe.parent) + os.pathsep + env["PATH"]
    identity = run(
        exe,
        "-I",
        "-c",
        """
import importlib.metadata as metadata
import json, platform, sys
from pathlib import Path
import p4py
if sys.prefix == sys.base_prefix or not Path(p4py.__file__).resolve().is_relative_to(sys.prefix):
    raise SystemExit("Expected a fresh, non-editable wheel installation")
print(json.dumps([platform.python_version(), metadata.version("p4py")]))
""",
    )
    actual, installed = json.loads(identity)
    require(actual.startswith(python + ".") and installed == VERSION, "Wrong interpreter or wheel")
    spec = run(exe, "tests/check_spec.py").strip()

    def suite(*args):
        output = run(exe, *args)
        result = re.search(r"^Ran (\d+) tests? in [\d.]+s\s+OK\s*\Z", output, re.MULTILINE)
        require(
            result and int(result[1]) > 0, "Empty suite, skipped test or incomplete test output"
        )
        return int(result[1])

    fast = suite("-m", "unittest", "discover", "-s", "tests")
    target = suite("tests/target.py")
    return {"python": actual, "specification": spec, "fast": fast, "target": target, "skipped": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", nargs="?", type=Path, default=ROOT / "dist")
    parser.add_argument("--python", action="append", choices=MATRIX, help="test one matrix entry")
    args = parser.parse_args()
    wheel = args.dist.resolve() / f"{PRODUCT}-py3-none-any.whl"
    sdist = args.dist.resolve() / f"{PRODUCT}.tar.gz"
    require(wheel.is_file() and sdist.is_file(), f"Build the {PRODUCT} wheel and sdist first")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        validate_files(wheel, sdist, work)
        tested = [
            installed_tests(version, wheel, work)
            for version in dict.fromkeys(args.python or MATRIX)
        ]
    versions = {}
    for tool in ("p4c-bm2-ss", "simple_switch"):
        text = subprocess.check_output([tool, "--version"], text=True, stderr=subprocess.STDOUT)
        versions[tool] = text.strip().splitlines()[-1]
    result = {
        "version": VERSION,
        "platform": f"{platform.system()} {platform.machine()}",
        "tools": versions,
        "runs": tested,
        "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (sdist, wheel)},
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
