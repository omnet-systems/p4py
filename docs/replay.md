# Replay the ten programs

The GitHub release includes a separate examples archive with ten Python programs and their verified BMv2 pipelines. Extract it and install the P4Py wheel in a fresh virtual environment. From the extracted directory, try the IPv4 router.

```sh
cd ipv4_router
p4py simulate ipv4_router.py --entries control.json < frames.hex > observed.jsonl
diff -u expected.jsonl observed.jsonl
```

A successful comparison prints nothing. The same commands work for every example using its directory and Python filename. Input lines use ingress port 0. The line labels are in `cases.json` at the archive root. For telemetry, the final management counter values are `[1, 2]` after all three frames in one session.

- `control.json` holds the input table entries for the Python CLI.
- `frames.hex` and `expected.jsonl` contain paired inputs and complete expected decisions.
- `pipeline/` contains the compiled P4, BMv2 JSON, source map, resource schema, encoded entries and report.
- `commands.txt` holds the table installation commands for an empty BMv2 pipeline. A table-free program has an empty file.

The archive uses p4c-bm2-ss 1.2.5.20 and BMv2 simple_switch 1.15.9. To regenerate the cases and repeat the target comparisons, follow the [verification guide](https://github.com/omnet-systems/p4py/blob/main/docs/verification.md) in a trusted source checkout and run `python tests/target.py --export build/examples`. The export checks every listed case in both Python and the isolated switch before publishing its output directory.
