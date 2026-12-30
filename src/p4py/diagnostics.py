"""Stable, machine-readable diagnostics. Positions are one-based, ends exclusive."""

import json
import sys
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Span:
    file: str
    line: int = 1
    column: int = 1
    end_line: int = 1
    end_column: int = 1


class Error(Exception):
    """A program, invocation or dependency error at the public API boundary."""

    def __init__(
        self,
        code: str,
        message: str,
        span: Span,
        hint: str = "",
        *,
        related: str = "",
        status: int | None = None,
    ):
        self.code = code
        self.message = message
        self.span = span
        self.hint = hint
        self.related = related
        self.status = status if status is not None else (2 if code.startswith("E5") else 1)
        super().__init__(f"{span.file}:{span.line}:{span.column}: {code} {message}")

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "code": self.code,
            "severity": "error",
            **asdict(self.span),
            "message": self.message,
            "hint": self.hint,
            **({"related": self.related} if self.related else {}),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Error":
        span = Span(**{key: data[key] for key in Span.__annotations__})
        return cls(
            data["code"],
            data["message"],
            span,
            data["hint"],
            related=data.get("related", ""),
            status=data.get("status"),
        )

    def report(self) -> int:
        print(json.dumps(self.to_dict(), ensure_ascii=False), file=sys.stderr)
        return self.status
