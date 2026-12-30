#!/usr/bin/env bash
# Build only. No repository writes, upload or target installation.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-dist}
mkdir -p "$out"
if compgen -G "$out/*.whl" >/dev/null || compgen -G "$out/*.tar.gz" >/dev/null; then
    echo "Choose a fresh output directory for this build." >&2
    exit 1
fi
# Use the commit time when building from a checkout. Archive users can set it.
: "${SOURCE_DATE_EPOCH:=$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
build=(uv build --no-build-logs --no-create-gitignore --build-constraints tools/build-constraints.txt)
"${build[@]}" --sdist --out-dir "$tmp/raw"
archive=$(basename "$tmp"/raw/*.tar.gz)
# Setuptools includes local file times and account IDs in its tar headers.
# Normalize those fields and build the wheel from the published sdist.
tar -xzf "$tmp/raw/$archive" -C "$tmp"
tar --format=posix --sort=name --numeric-owner --owner=0 --group=0 \
    --mode='u+rwX,go+rX,go-w' --mtime="@$SOURCE_DATE_EPOCH" \
    --pax-option=delete=atime,delete=ctime -C "$tmp" -cf - "${archive%.tar.gz}" \
    | gzip -n >"$tmp/$archive"
"${build[@]}" --wheel "$tmp/$archive" --out-dir "$tmp/wheel"
cp "$tmp/$archive" "$tmp"/wheel/*.whl "$out/"
(cd "$out" && sha256sum *.tar.gz *.whl)
