"""Run the original Python function once for each well-formed frame."""
from __future__ import annotations

from contextlib import redirect_stdout
from contextvars import ContextVar
import inspect
import json
from pathlib import Path
import runpy
import sys
from typing import Callable

from .analyze import analyze
from .diagnostics import Error, Span
from .packets import Malformed, Packet
from .source import check_registration
from .values import Decision, Frame, Port, Result, drop

Callback = Callable[[Packet], Decision]
_registrations: ContextVar[list[Callback] | None] = ContextVar("registrations", default=None)


class Session:
    """A validated Python callback with per-session resources and fresh packet views."""

    def __init__(self, callback: Callback):
        self.plan = analyze(callback)
        self._callback = callback

    def process(self, frame: bytes | Frame, *, ingress: int = 0) -> Result:
        if isinstance(frame, Frame):
            if ingress != 0:
                raise ValueError("ingress is already set in the frame")
        else:
            frame = Frame(frame, ingress)
        try:
            packet = Packet(frame)
        except Malformed:
            return Result(drop(), None)
        decision = self._callback(packet)
        if not isinstance(decision, Decision):
            raise Error("E002", "Expected send(port) or drop()", self.plan.origin)
        return Result(decision, None if decision.port is None else packet.serialize())


def stream(session: Session, ingress: int = 0):
    try:
        port = Port(ingress)
    except (ValueError, TypeError) as exc:
        raise Error("E502", str(exc), Span("<ingress>")) from None
    for line_number, line in enumerate(sys.stdin, 1):
        try:
            data = bytes.fromhex(line)
        except ValueError:
            raise Error("E502", "Expected one hex-encoded frame per line",
                        Span("<stdin>", line_number, 1, line_number, len(line.rstrip()) + 1)) from None
        print(json.dumps(session.process(data, ingress=port).to_dict()), flush=True)


def run(callback: Callback) -> None:
    """Capture a trusted program or serve stdin synchronously in direct script mode."""
    registry = _registrations.get()
    if registry is not None:
        registry.append(callback)
        return
    caller = sys._getframe(1)
    try:
        path = Path(caller.f_code.co_filename)
        guard = check_registration(path)
        if caller.f_code.co_name != "<module>" or caller.f_lineno != guard.line:
            raise Error("E001", "run must be called directly in the main guard", guard)
        stream(Session(callback))
    except Error as exc:
        raise SystemExit(exc.report()) from None


def capture(path: Path) -> Session:
    """Execute construction once in the worker, apart from the CLI's JSON output."""
    guard = check_registration(path)
    registry = []
    token = _registrations.set(registry)
    original_path, original_argv = sys.path[:], sys.argv
    try:
        sys.path.insert(0, str(path.parent))
        sys.argv = [str(path)]
        with redirect_stdout(sys.stderr):
            runpy.run_path(str(path), run_name="__main__")
    except Error:
        raise
    except (Exception, SystemExit) as exc:
        span = guard
        for location in inspect.getinnerframes(exc.__traceback__):
            if location.filename == str(path):
                span = Span(path.name, location.lineno, 1, location.lineno, 2)
        code = "E001" if span.line == guard.line else "E101"
        raise Error(code, f"Construction failed: {type(exc).__name__}: {exc}", span) from None
    finally:
        sys.path[:] = original_path
        sys.argv = original_argv
        _registrations.reset(token)
    if len(registry) != 1 or not callable(registry[0]) or inspect.iscoroutinefunction(registry[0]):
        raise Error("E001", "Register exactly one synchronous callback", guard)
    return Session(registry[0])
