"""Frame-level simulation tests for examples/forwarding.py."""

import json
from pathlib import Path
import random
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
FORWARDING_REL = "examples/forwarding.py"
VECTORS_PATH = REPO_ROOT / "tests" / "vectors.json"
RANDOM_SEED = 20260301
SUBPROCESS_TIMEOUT_S = 15

EXECUTION_MODES = (
    ("direct", [sys.executable, FORWARDING_REL]),
    ("cli", [sys.executable, "-m", "p4py", "simulate", FORWARDING_REL]),
)


def _run_forwarding(command: list[str], stdin_text: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        input=stdin_text,
        text=True,
        encoding="utf-8",
        capture_output=True,
        cwd=REPO_ROOT,
        timeout=SUBPROCESS_TIMEOUT_S,
        check=False,
    )


def _parse_json_lines(stdout: str) -> list[dict[str, object]]:
    lines = stdout.splitlines()
    return [json.loads(line) for line in lines]


class ForwardingFrameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        all_vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        cls.forwarding_vectors = all_vectors[:2]
        if len(cls.forwarding_vectors) != 2:
            raise AssertionError("Expected at least two vector rows in tests/vectors.json")
        for row in cls.forwarding_vectors:
            if row["program"] != "forwarding":
                raise AssertionError(f"Expected forwarding vector row, got {row['program']!r}")

    def test_first_two_vectors_individually(self) -> None:
        for index, row in enumerate(self.forwarding_vectors):
            stdin_text = f"{row['frame_hex']}\n"
            for mode, command in EXECUTION_MODES:
                with self.subTest(mode=mode, vector_index=index):
                    result = _run_forwarding(command, stdin_text)
                    self.assertEqual(result.returncode, 0, msg=result.stderr)
                    self.assertEqual(result.stderr, "")
                    records = _parse_json_lines(result.stdout)
                    self.assertEqual(records, [row["expected"]])

    def test_first_two_vectors_as_json_lines_stream(self) -> None:
        stdin_text = "\n".join(row["frame_hex"] for row in self.forwarding_vectors) + "\n"
        expected = [row["expected"] for row in self.forwarding_vectors]
        for mode, command in EXECUTION_MODES:
            with self.subTest(mode=mode):
                result = _run_forwarding(command, stdin_text)
                self.assertEqual(result.returncode, 0, msg=result.stderr)
                self.assertEqual(result.stderr, "")
                records = _parse_json_lines(result.stdout)
                self.assertEqual(records, expected)

    def test_ethernet_header_14_and_13_byte_boundaries(self) -> None:
        frame_14 = "02000000000102000000000288b5"
        frame_13 = "02000000000102000000000288"
        self.assertEqual(len(bytes.fromhex(frame_14)), 14)
        self.assertEqual(len(bytes.fromhex(frame_13)), 13)

        cases = (
            ("14-byte-header", frame_14, {"decision": "send", "port": 1, "frame_hex": frame_14}),
            ("13-byte-truncated", frame_13, {"decision": "drop", "port": None, "frame_hex": None}),
        )
        for label, frame_hex, expected in cases:
            for mode, command in EXECUTION_MODES:
                with self.subTest(mode=mode, case=label):
                    result = _run_forwarding(command, f"{frame_hex}\n")
                    self.assertEqual(result.returncode, 0, msg=result.stderr)
                    self.assertEqual(result.stderr, "")
                    records = _parse_json_lines(result.stdout)
                    self.assertEqual(records, [expected])

    def test_invalid_hex_exits_2_with_stderr_diagnostic(self) -> None:
        invalid_inputs = (
            ("non-hex", "not-valid-hex\n"),
            ("odd-length", "02000000000102000000000288b\n"),
        )
        for label, stdin_text in invalid_inputs:
            for mode, command in EXECUTION_MODES:
                with self.subTest(mode=mode, case=label):
                    result = _run_forwarding(command, stdin_text)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, "")
                    self.assertTrue(
                        result.stderr.strip(),
                        msg=f"Expected diagnostic on stderr for {label} in {mode} mode",
                    )

    def test_randomized_payload_preservation(self) -> None:
        rng = random.Random(RANDOM_SEED)
        payload_lengths = (0, 1, 7, 16, 46, 50, 64, 128)
        frames: list[bytes] = []
        for payload_len in payload_lengths:
            header = rng.randbytes(14)
            payload = rng.randbytes(payload_len)
            frames.append(header + payload)

        stdin_text = "\n".join(frame.hex() for frame in frames) + "\n"
        expected = [
            {"decision": "send", "port": 1, "frame_hex": frame.hex()}
            for frame in frames
        ]

        for mode, command in EXECUTION_MODES:
            with self.subTest(mode=mode, seed=RANDOM_SEED):
                result = _run_forwarding(command, stdin_text)
                self.assertEqual(
                    result.returncode,
                    0,
                    msg=f"seed={RANDOM_SEED}, stderr={result.stderr!r}",
                )
                self.assertEqual(result.stderr, "", msg=f"seed={RANDOM_SEED}")
                records = _parse_json_lines(result.stdout)
                self.assertEqual(len(records), len(expected), msg=f"seed={RANDOM_SEED}")
                for index, (actual, want) in enumerate(zip(records, expected)):
                    self.assertEqual(
                        actual,
                        want,
                        msg=f"seed={RANDOM_SEED}, frame_index={index}",
                    )
                    self.assertEqual(
                        bytes.fromhex(str(actual["frame_hex"])),
                        frames[index],
                        msg=f"seed={RANDOM_SEED}, frame_index={index}",
                    )

    def test_import_guard_does_not_start_simulation(self) -> None:
        sample_stdin = f"{self.forwarding_vectors[0]['frame_hex']}\n"
        script = (
            "import importlib.util, sys\n"
            "path, expected_stdin = sys.argv[1], sys.argv[2]\n"
            "spec = importlib.util.spec_from_file_location('forwarding_import_check', path)\n"
            "assert spec is not None and spec.loader is not None\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            "assert callable(module.receive)\n"
            "remaining = sys.stdin.read()\n"
            "assert remaining == expected_stdin, f'stdin was consumed on import: {remaining!r}'\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script, FORWARDING_REL, sample_stdin],
            input=sample_stdin,
            text=True,
            encoding="utf-8",
            capture_output=True,
            cwd=REPO_ROOT,
            timeout=SUBPROCESS_TIMEOUT_S,
            check=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
