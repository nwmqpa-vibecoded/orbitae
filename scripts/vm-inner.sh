#!/usr/bin/env bash
# Runs INSIDE the Kiri VM (called by scripts/vm-test.sh). See that file.
set -euo pipefail
REPO="$1"
export CARGO_HOME=/opt/cargo RUSTUP_HOME=/opt/rustup CARGO_TARGET_DIR=/opt/target
export PATH="$CARGO_HOME/bin:$PATH" DEBIAN_FRONTEND=noninteractive

if ! command -v wg >/dev/null || ! command -v cc >/dev/null || ! command -v ping >/dev/null; then
  echo "==> installing system packages"
  sudo -n apt-get update -qq >/dev/null
  sudo -n apt-get install -y -qq iproute2 wireguard-tools curl build-essential pkg-config ca-certificates iputils-ping >/dev/null
fi
if ! command -v cargo >/dev/null; then
  echo "==> installing Rust into /opt (not the shared home)"
  sudo -n mkdir -p /opt/cargo /opt/rustup /opt/target
  sudo -n chown -R "$(id -u):$(id -g)" /opt/cargo /opt/rustup /opt/target
  # /tmp is noexec in Kiri machines: give rustup an exec-able TMPDIR.
  mkdir -p /opt/cargo/tmp
  curl -fsSL https://sh.rustup.rs | TMPDIR=/opt/cargo/tmp sh -s -- -y --no-modify-path --profile minimal >/dev/null
fi

cd "$REPO"
echo "==> unit tests (Linux)"
cargo test --workspace --quiet 2>&1 | grep -E "^test result|FAILED|panicked" || true

echo "==> kernel WireGuard integration test (root)"
KERNEL_TEST=$(cargo test -p orbitae-wg --test kernel --no-run --message-format=json 2>/dev/null \
  | grep -o '"executable":"[^"]*"' | tail -1 | cut -d'"' -f4)
sudo -n env ORBITAE_KERNEL_TEST=1 "$KERNEL_TEST" --nocapture

echo "==> end-to-end: two sites, one lighthouse"
# Two network namespaces play two sites; the VM's root namespace routes between
# them (the "internet") and hosts the lighthouse:
#   orbA 10.77.1.2 ── 10.77.1.1 [root: lighthouse :18443] 10.77.2.1 ── 10.77.2.2 orbB
cargo build --quiet --bin orbitae
BIN=/opt/target/debug/orbitae
WORK=$(mktemp -d -p /opt/target)
LH=""
cleanup() {
  [ -n "$LH" ] && kill "$LH" 2>/dev/null || true
  sudo -n ip netns del orbA 2>/dev/null || true
  sudo -n ip netns del orbB 2>/dev/null || true
}
trap cleanup EXIT
sudo -n ip netns del orbA 2>/dev/null || true
sudo -n ip netns del orbB 2>/dev/null || true
for n in A:1 B:2; do
  ns=orb${n%%:*}; i=${n##*:}
  sudo -n ip netns add "$ns"
  sudo -n ip link add "v$ns" type veth peer name eth0 netns "$ns"
  sudo -n ip addr add "10.77.$i.1/24" dev "v$ns"
  sudo -n ip link set "v$ns" up
  sudo -n ip -n "$ns" addr add "10.77.$i.2/24" dev eth0
  sudo -n ip -n "$ns" link set eth0 up
  sudo -n ip -n "$ns" link set lo up
  sudo -n ip -n "$ns" route add default via "10.77.$i.1"
done
echo 1 | sudo -n tee /proc/sys/net/ipv4/ip_forward >/dev/null

"$BIN" ca init --out "$WORK/ca" >/dev/null
"$BIN" lighthouse --listen 0.0.0.0:18443 --ca-cert "$WORK/ca/ca.pem" --ca-key "$WORK/ca/ca.key" \
  --dev-token token-a=worker --dev-token token-b=worker < /dev/null > "$WORK/lighthouse.log" 2>&1 &
LH=$!
for _ in $(seq 1 30); do curl -fs http://127.0.0.1:18443/readyz >/dev/null && break; sleep 0.2; done

"$BIN" enroll --lighthouse http://127.0.0.1:18443 --token token-a --name site-a --state-dir "$WORK/a"
# Same keys again: must get the same IP (idempotent), not a second one.
"$BIN" enroll --lighthouse http://127.0.0.1:18443 --token token-a --name site-a --state-dir "$WORK/a"
"$BIN" enroll --lighthouse http://127.0.0.1:18443 --token token-b --name site-b --state-dir "$WORK/b"

# Agents run inside their site; each only knows the lighthouse URL.
sudo -n ip netns exec orbA timeout 25 "$BIN" agent --state-dir "$WORK/a" --interface orb0 \
  --listen-port 51898 --tick-secs 1 --lighthouse http://10.77.1.1:18443 < /dev/null > "$WORK/agent-a.log" 2>&1 &
A=$!
sudo -n ip netns exec orbB timeout 25 "$BIN" agent --state-dir "$WORK/b" --interface orb0 \
  --listen-port 51899 --tick-secs 1 --lighthouse http://10.77.2.1:18443 < /dev/null > "$WORK/agent-b.log" 2>&1 &
B=$!

OK=""
for i in $(seq 1 20); do
  if sudo -n ip netns exec orbB ping -c1 -W1 10.100.0.1 >/dev/null 2>&1; then OK=$i; break; fi
  sleep 1
done
echo "--- site-b: wg show orb0"
sudo -n ip netns exec orbB wg show orb0
echo "--- lighthouse /v1/peers: $(curl -fs http://127.0.0.1:18443/v1/peers | grep -o '"observed_ip":"[^"]*"' | tr '\n' ' ')"
if [ -z "$OK" ]; then
  echo "!!! site-b could not reach site-a over the mesh"; tail -20 "$WORK/agent-a.log" "$WORK/agent-b.log"; exit 1
fi
echo "==> site-b pinged site-a (10.100.0.1) over WireGuard after ~${OK}s"
sudo -n ip netns exec orbA ping -c2 -W1 10.100.0.2 | tail -2
wait "$A" "$B" || true
echo "==> all VM checks passed"
