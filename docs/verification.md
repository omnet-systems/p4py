# Reproduce the release checks

Run the following in a trusted checkout with Python 3.11 or newer. Source construction executes Python. Keep untrusted programs away from credentials and privileged environments.

## Local checks

```sh
python -m pip install -e .
python tests/check_spec.py
python -m unittest discover -s tests
```

The first test command parses the design, examples and fixture file without executing the examples. The fast suite needs no P4 tools.

## Target checks on Linux x86-64

The reference environment is Ubuntu 26.04.1 LTS on x86-64. It needs Bash, curl, dpkg-deb, sha256sum, cpp, iproute2, util-linux with unshare, system Python 3, libstdc++, libdbus, OpenSSL 3 and zlib. The kernel must permit unprivileged user and network namespaces, veth and packet sockets within that namespace.

```sh
tools/fetch_target.sh
export PATH="$PWD/build/p4tools/bin:$PATH"
python tests/target.py
```

The [fetch script](../tools/fetch_target.sh) downloads packages from the [P4 project repository](https://download.opensuse.org/repositories/home:/p4lang/Debian_12/) and the [Debian archive](https://deb.debian.org/debian/). It checks the [pinned SHA-256 values](../tools/target.sha256) before extracting any package. It installs nothing globally. Reuse the PATH line in later shells. The required versions are p4c-bm2-ss 1.2.5.20 and BMv2 simple_switch 1.15.9, including simple_switch_CLI.

The harness creates a private network namespace. It refuses to configure links unless only a fresh loopback interface exists. It checks management readiness, injects synthetic inputs on port 0, observes all three test ports, and waits for a switch completion event on each send or drop. It uses file input when the host would discard a partial Ethernet header or VLAN tag before the switch. A timeout or missing tool fails the test.

## Build and verify a release candidate

Use uv, GNU tar and gzip. Have CPython 3.11 through 3.14 available to uv before running the offline verification. Keep the target tools on PATH.

```sh
tools/build_release.sh dist
tools/build_release.sh build/repeat
(cd dist && sha256sum *.tar.gz *.whl) > build/SHA256SUMS
(cd build/repeat && sha256sum -c ../SHA256SUMS)
python3 tools/verify_release.py dist > build/verification.json
```

The [release build](../tools/build_release.sh) pins setuptools, normalizes archive metadata and builds the wheel from the resulting source archive. It uses the latest commit time unless you set SOURCE_DATE_EPOCH. Choose fresh output directories for each run. Ordinary source installs do not use the release script.

The [release gate](../tools/verify_release.py) compares both distributions with the checkout. It copies the documentation, tests and examples out of the source archive, leaves the package sources out of the test directory, and installs the wheel without dependencies or network access in a new environment for each Python version. It checks the import location, runs the [tutorial](tutorial.md) through the target suite, and fails on missing dependencies, skipped cases or unsuccessful tests. For local debugging, `--python 3.11` runs one interpreter. The full release requires all four.

Builds, release tagging and distribution uploads are separate operations.

## Release evidence

The release includes `verification.json` with the exact interpreter versions, suite counts, target versions and hashes of the wheel and source archive. `SHA256SUMS` covers the published files. Download the [release assets](https://github.com/omnet-systems/p4py/releases/tag/v0.1.0rc2) into one directory and run `sha256sum -c SHA256SUMS` there.

The [example archive](replay.md) pairs the ten original Python sources with 51 inputs, expected decisions, control-plane configuration, and the generated and compiled programs. This separate export repeats the comparisons in fresh switch instances. It counts the input rows once, regardless of how many checks run per frame.

```sh
python tests/target.py --export build/examples
```

| Check | Evidence |
| --- | --- |
| Reproducibility | Two independent builds of each example match byte for byte, including p4c JSON and source maps. Release builds compare both the wheel and sdist. |
| Inputs and state | All five original vector rows start fresh. The switch fixture also inserts and replaces entries on one live pipeline, checks the installed keys and verifies port 0. |
| Routing | 16 cases with competing prefixes, TTL limits, complete MAC rewrites, checksum, data and padding. |
| Protocol profiles | 26 cases through PCAP with additional virtual-link checks. Malformed inputs drop before counters. |
| Mixed IP families | UDP under IPv4 and TCP under IPv6 in one program. Opaque bytes outside each selected path are forwarded unchanged. A second program alternates six TCP edits across both families. |
| Table updates | Ambiguous batches fail before installation. A live table supplies 12-bit VLAN IDs, including an update to zero with nonzero priority and drop eligibility. |
| Checksums | 40 seeded IPv4 TCP translations and 14 IPv6 edit and boundary cases with independent pseudo-header calculations. The inputs include wrong incoming checksums, odd lengths and nonzero link padding. |
| Counters | Synchronized reads after the telemetry sequence observe [1, 2]. A separate program accesses one counter through two module aliases. |
| Diagnostics | Both success and failure paths for the CLI. Stub compiler failures verify Python source mapping and generated P4 locations. Positive target cases require the actual pinned compiler and switch. |

The forwarding seed is `20260301`. The NAT seed is `0xB4C0`. On a packet mismatch, the harness reports the path to a private temporary directory containing `case.json` and the tested pipeline. The file records the synthetic inputs, expected outputs and preceding control commands, or the PCAP frames and drop positions. These are correctness checks on a software switch. The suite excludes performance measurements, vendor deployment, physical memory allocation and multithreaded state guarantees.

## Packaging audit

The release build uses uv 0.9.22 and [setuptools](https://github.com/pypa/setuptools/blob/main/LICENSE) 84.2.1 as external tools. The artifacts use the project's [Apache License 2.0](../LICENSE). The wheel contains the P4Py modules, distribution metadata and license. It declares no runtime dependencies. The source distribution adds examples, documentation, tests and scripts. Neither distribution bundles the external target binaries, third-party Python packages or device credentials.

Run `twine check --strict dist/*.whl dist/*.tar.gz` and `check-wheel-contents dist/*.whl` from a separate packaging environment. The reference checks use Twine 7.0.0 and check-wheel-contents 0.6.3.
