# Contributing

Start with Python 3.11 or newer and run `python3 tests/check_spec.py`. No external dependencies are needed for this design check. Read the [roadmap](docs/roadmap.md) before adding an API.

For a language change include the smallest Python example, expected behavior, one rejection case, target implications and the rationale. Include simulator and compiler tests with implementation changes. State which checks were run and which require external tools. Never execute untrusted construction code with access to secrets. Use synthetic packet fixtures and remove private paths from logs.
