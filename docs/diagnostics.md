# Diagnostics and command contract

Use `p4py --version` for the installed version. `python -m p4py` accepts the same subcommands.

| Command | Output |
| --- | --- |
| `p4py check --syntax-only FILE` | Registration and syntax status. The file is never imported. |
| `p4py check FILE` | Execute trusted construction and validate all reachable paths. Print a JSON plan. |
| `p4py simulate FILE [--entries JSON] [--ingress N]` | Accept a hex frame per input line and print a JSON result per frame. Default ingress is 0. |
| `p4py build FILE -o DIR [--entries JSON] [--verify]` | Emit the program and metadata. Only `--verify` invokes p4c and adds `program.json`. |
| `p4py table-commands DIR` | Validate the emitted table data and print simple_switch_CLI commands. |

Machine output goes to stdout. Diagnostics and tool logs go to stderr. Exit status is 0 on success, 1 for program errors, 2 for invocation or dependency failures and 3 for internal errors. Invalid command-line syntax produces usage text. The default build stays local.

Example structured diagnostic for an unchecked IPv4 read, using one-based positions and exclusive end columns.

```json
{"version":1,"code":"E201","severity":"error","file":"router.py","line":7,"column":12,"end_line":7,"end_column":27,"message":"receive: IPv4 may be absent","hint":"Return early when packet.ipv4 is None."}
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
| E502 | Invalid frame text, files, output directory, schema or invocation data |
| E900 | Compiler worker failed or returned an invalid response |

Retain the original backend message as related detail. If no reliable source mapping exists, identify the generated symbol and compiler stage instead of guessing a Python location. Keep stable codes across wording changes.

A malformed Ethernet frame is a packet drop. Invalid hexadecimal input is an invocation error. An entries file containing malformed JSON gives E502. A well-formed entry that violates the program's types or requests an unknown resource gives E102. Missing tools, unusable versions and unusable target output give E501. If p4c rejects the program, E401 includes its message in `related`.

Repeated names in a JSON object give E502 at the file boundary. Distinct names that decode to the same table key in one batch give E102 during type checking. Neither failure changes the session or publishes build artifacts.
