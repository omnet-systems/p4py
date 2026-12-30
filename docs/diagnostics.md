# Diagnostics and command contract

Planned commands accept a Python file. check validates a trusted program, simulate processes frames, build emits P4, and build --verify additionally invokes the target compiler. Expose a separate syntax-only mode. Keep machine output on stdout and logs on stderr. Exit 0 on success, 1 for program errors, 2 for invocation or dependency failures and 3 for internal errors.

Example structured diagnostic for an unchecked IPv4 read, using one-based positions and exclusive end columns.

```json
{"version":1,"code":"E201","severity":"error","file":"router.py","line":7,"column":12,"end_line":7,"end_column":27,"message":"IPv4 may be absent","hint":"Return early when packet.ipv4 is None."}
```

| Code | Required fixture |
| --- | --- |
| E001 | Missing or duplicate registration |
| E002 | Callback path without a decision |
| E101 | Unsupported reachable Python, with call chain |
| E102 | Unsafe range, with expected and inferred intervals |
| E201 | Missing protocol or unchecked optional lookup |
| E301 | Unsupported target feature or resource request |
| E401 | Target rejection mapped through generated lines |
| E501 | Missing external tool, distinct from invalid source |

Retain the original backend message as related detail. If no reliable source mapping exists, identify the generated symbol and compiler stage instead of guessing a Python location. Keep stable codes across wording changes.
