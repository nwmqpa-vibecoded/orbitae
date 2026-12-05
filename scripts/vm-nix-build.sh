#!/usr/bin/env bash
# Build the flake for Linux inside a Kiri VM (this Mac has no Linux builder).
#
#   ./scripts/vm-nix-build.sh            # VM orbitae-lh1, aarch64-linux
#
# Installs single-user Nix in the VM on first use. Kiri shares /Users *and*
# $HOME with the VM, so Nix gets HOME=/opt/nixhome inside it: an install with
# the shared HOME would overwrite this Mac's ~/.nix-profile and ~/.config/nix.
set -euo pipefail
VM="${VM:-orbitae-lh1}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
kiri machine shell "$VM" -- bash -s "$REPO" <<'INNER'
set -euo pipefail
REPO="$1"
export HOME=/opt/nixhome TMPDIR=/opt/nixhome/tmp   # /tmp is noexec in Kiri
export NIX_CONFIG="experimental-features = nix-command flakes"
sudo -n mkdir -p /nix /opt/nixhome
sudo -n chown "$(id -u):$(id -g)" /nix /opt/nixhome
mkdir -p "$TMPDIR"
if ! command -v git >/dev/null || ! command -v xz >/dev/null; then
  sudo -n apt-get install -y -qq git xz-utils curl >/dev/null
fi
if [ ! -e "$HOME/.nix-profile/bin/nix" ]; then
  echo "==> installing Nix (single-user) in the VM"
  curl -fsSL https://nixos.org/nix/install -o "$HOME/install-nix.sh"
  sh "$HOME/install-nix.sh" --no-daemon --no-modify-profile --yes >/dev/null
fi
export PATH="$HOME/.nix-profile/bin:$PATH"
git config --global --add safe.directory "$REPO" 2>/dev/null || true
echo "==> nix build ($(uname -m)-linux)"
nix build "git+file://$REPO#orbitae" --out-link "$HOME/result-orbitae" -L 2>&1 \
  | grep -E "test result: |error(\[|:)|FAILED|Finished cargo(Build|Check|Install)Hook" | grep -v "ok. 0 passed" || true
test -x "$HOME/result-orbitae/bin/orbitae" || { echo "!!! build failed"; exit 1; }
"$HOME/result-orbitae/bin/orbitae" --version
echo "==> $(readlink -f "$HOME/result-orbitae")"
INNER
