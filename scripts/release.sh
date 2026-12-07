#!/usr/bin/env bash
# Cut a release: checks, tag, push, wait for the build, pull the hash pin.
#
#   scripts/release.sh v0.1.1
#
# The version must already be in Cargo.toml (workspace.package.version) and
# committed on main. The release workflow does the rest: both binaries, the
# GitHub release, and a commit pinning nix/release.json on main.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

tag=${1:?usage: scripts/release.sh vX.Y.Z}
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version tag: $tag" >&2; exit 1; }
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
[ "$tag" = "v$version" ] || { echo "Cargo.toml says $version, not ${tag#v}" >&2; exit 1; }
[ "$(git branch --show-current)" = main ] || { echo "release from main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "uncommitted changes" >&2; exit 1; }
git fetch -q origin
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] ||
    { echo "main differs from origin/main: push or pull first" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && { echo "$tag exists" >&2; exit 1; }

cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features

git tag "$tag"
git push origin "$tag"
echo "waiting for the release build of $tag"
sleep 10
run=$(gh run list --workflow release --limit 1 --json databaseId -q '.[0].databaseId')
gh run watch "$run" --exit-status
git pull --rebase -q origin main
echo "released $tag; nix/release.json is pinned:"
cat nix/release.json
echo "next, in the fleet repository: scripts/bump_orbitae.sh"
