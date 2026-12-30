#!/usr/bin/env bash
# Download and extract a local, version-pinned target. No package installation.
set -euo pipefail
[[ $(uname -sm) == "Linux x86_64" ]] || { echo "Requires Linux x86-64" >&2; exit 1; }
for tool in curl sha256sum dpkg-deb cpp unshare ip /usr/bin/python3; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
cd "$(dirname "$0")/.."
out="$PWD/build/p4tools"
if [[ -e $out || -L $out ]]; then
    echo "Refusing to replace $out. Move it aside to fetch a new copy." >&2
    exit 1
fi
mkdir -p build
temp=$(mktemp -d "$PWD/build/.p4tools.XXXXXXXX")
trap 'rm -rf -- "$temp"' EXIT
mkdir -p "$temp/root/bin"
while read -r hash package; do
    case "$package" in
        amd64/*) base=https://download.opensuse.org/repositories/home:/p4lang/Debian_12 ;;
        pool/*) base=https://deb.debian.org/debian ;;
        *) echo "Unknown target package $package" >&2; exit 1 ;;
    esac
    echo "Fetching ${package##*/}"
    curl --proto '=https' --fail --silent --show-error --location --retry 2 --max-time 180 \
        "$base/$package" -o "$temp/package.deb"
    printf '%s  %s\n' "$hash" "$temp/package.deb" | sha256sum --check --status || {
        echo "Checksum mismatch for $package" >&2; exit 1;
    }
    dpkg-deb --extract "$temp/package.deb" "$temp/root"
done <tools/target.sha256

# Scope the unpacked libraries and Python modules to the three target commands.
for tool in p4c-bm2-ss simple_switch simple_switch_CLI; do
    cat >"$temp/root/bin/$tool" <<'WRAPPER'
#!/bin/sh
set -eu
root=$(cd "$(dirname "$0")/../usr" && pwd)
export LD_LIBRARY_PATH="$root/lib:$root/lib/x86_64-linux-gnu"
export P4C_16_INCLUDE_PATH="$root/share/p4c/p4include"
export PYTHONPATH="$root/lib/python3/dist-packages"
exec "$root/bin/${0##*/}" "$@"
WRAPPER
    chmod +x "$temp/root/bin/$tool"
done
"$temp/root/bin/p4c-bm2-ss" --version
"$temp/root/bin/simple_switch" --version
"$temp/root/bin/simple_switch_CLI" --help >/dev/null
mv -T "$temp/root" "$out"
echo 'From the repository root, run  export PATH="$PWD/build/p4tools/bin:$PATH"'
