"""Build a replayable bundle with the Python sources and verified target pipelines."""

import json
import shutil
import tempfile
from pathlib import Path

from protocol_vectors import ENTRIES, protocol_cases
from router_vectors import ROUTES, router_cases
from support import EXAMPLES, ROOT, example

from p4py import Session, build, table_commands


def programs():
    rows = protocol_cases()
    vectors = json.loads((ROOT / "tests/vectors.json").read_text())
    frame = bytes.fromhex(vectors[0]["frame_hex"])
    rows.update(
        forwarding=[("send", frame, 1, frame), ("short", frame[:13], None, None)],
        ethernet_switch=[("send", frame, 2, frame), ("miss", bytes(60), None, None)],
        ipv4_router=router_cases(),
    )
    config = dict(ENTRIES, ethernet_switch=vectors[3]["entries"], ipv4_router=ROUTES)
    return rows, config


def _record(directory, name, rows, entries):
    from switch import Switch, check_pcap

    directory.mkdir()
    source = directory / f"{name}.py"
    shutil.copyfile(EXAMPLES / source.name, source)
    pipeline = directory / "pipeline"
    build(source, pipeline, verify=True, entries=entries)
    commands = table_commands(pipeline)
    (directory / "control.json").write_text(json.dumps(entries, indent=2, sort_keys=True) + "\n")
    (directory / "commands.txt").write_text("".join(c + "\n" for c in commands))
    (directory / "frames.hex").write_text("".join(frame.hex() + "\n" for _, frame, _, _ in rows))
    session = Session(example(name).receive)
    session.install(entries)
    results = []
    for label, frame, port, output in rows:
        expected = {
            "decision": "drop" if port is None else "send",
            "port": port,
            "frame_hex": output.hex() if output is not None else None,
        }
        actual = session.process(frame).to_dict()
        if expected != actual:
            raise AssertionError(f"{name} {label}: {frame.hex()} expected {expected}, got {actual}")
        results.append(json.dumps(expected))
    (directory / "expected.jsonl").write_text("\n".join(results) + "\n")

    if any(len(frame) < 14 for _, frame, _, _ in rows):
        if commands:
            raise ValueError("File input requires an empty table configuration")
        check_pcap(
            pipeline,
            [f for _, f, _, _ in rows],
            {p: [out for _, _, port, out in rows if port == p] for p in range(3)},
            drops=[i for i, row in enumerate(rows) if row[2] is None],
        )
    else:
        with Switch(pipeline) as target:
            for command in commands:
                if "Entry has been added" not in target.command(command):
                    raise AssertionError(command)
            for _, data, port, output in rows:
                target.expect(data, port, output)
            if name == "telemetry":
                observed = target.counters("p4py_traffic", 2)
                if observed != [1, 2] or session.resources["traffic"].values() != tuple(observed):
                    raise AssertionError("Expected counters [1, 2] on both paths")


def export(directory: Path):
    """Only called by target.py after isolation and version checks."""
    if directory.exists() or directory.is_symlink():
        raise SystemExit("Choose a new output directory for the examples")
    directory.parent.mkdir(parents=True, exist_ok=True)
    rows, config = programs()
    with tempfile.TemporaryDirectory(dir=directory.parent) as temp:
        stage = Path(temp) / "examples"
        stage.mkdir()
        shutil.copyfile(ROOT / "LICENSE", stage / "LICENSE")
        shutil.copyfile(ROOT / "docs/replay.md", stage / "README.md")
        for name in ["forwarding", *sorted(rows.keys() - {"forwarding"})]:
            _record(stage / name, name, rows[name], config.get(name, {}))
            print(f"{name} passed {len(rows[name])} cases on Python and BMv2", flush=True)
        cases = {name: [label for label, *_ in tests] for name, tests in rows.items()}
        (stage / "cases.json").write_text(json.dumps(cases, indent=2, sort_keys=True) + "\n")
        stage.rename(directory)
