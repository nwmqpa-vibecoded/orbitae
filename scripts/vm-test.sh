#!/usr/bin/env bash
# Build and test the Linux-only parts of orbitae in a Kiri VM:
#   1. kernel WireGuard integration test (crates/orbitae-wg/tests/kernel.rs)
#   2. end-to-end smoke test: CA → lighthouse → enroll → agent brings up wg0
#
# Usage: scripts/vm-test.sh [machine-name]   (default: orbitae-lh1)
#
# The in-VM steps live in scripts/vm-inner.sh and run by path (feeding them on
# stdin let background processes swallow the rest of the script).
#
# The VM shares /Users with macOS, including $HOME. The Rust toolchain and
# build output therefore live in /opt inside the VM, so the Mac's ~/.cargo
# and ./target are never touched.
set -euo pipefail

VM="${1:-orbitae-lh1}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

if ! kiri machine list | awk 'NR>1 {print $1}' | grep -x "$VM" >/dev/null; then
  kiri machine create "$VM" --distro debian --systemd
fi

# ORBITAE_BIN=<path inside the VM>: run the end-to-end part against that
# binary (e.g. the Nix build from scripts/vm-nix-build.sh) instead of cargo's.
kiri machine shell "$VM" -- bash "$REPO/scripts/vm-inner.sh" "$REPO" "${ORBITAE_BIN:-}"
