#!/usr/bin/env bash
# Pin nix/release.json to a published release's binaries.
#   scripts/update-release.sh [vX.Y.Z]     (default: the workspace version)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
version=${1:-v$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)}
version=${version#v}
repo=nwmqpa-vibecoded/orbitae
json=$(printf '{\n  "version": "%s",\n  "hashes": {' "$version")
sep=
for arch in x86_64-linux aarch64-linux; do
    hex=$(curl -fsSL "https://github.com/$repo/releases/download/v$version/orbitae-$arch.sha256" | cut -d' ' -f1)
    sri=$(nix hash convert --hash-algo sha256 --to sri "$hex")
    json+=$(printf '%s\n    "%s": "%s"' "$sep" "$arch" "$sri")
    sep=,
done
printf '%s\n  }\n}\n' "$json" >nix/release.json
cat nix/release.json
