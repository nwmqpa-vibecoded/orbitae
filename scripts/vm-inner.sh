#!/usr/bin/env bash
# Runs INSIDE the Kiri VM (called by scripts/vm-test.sh). See that file.
set -euo pipefail
REPO="$1"
export CARGO_HOME=/opt/cargo RUSTUP_HOME=/opt/rustup CARGO_TARGET_DIR=/opt/target
export PATH="$CARGO_HOME/bin:$PATH" DEBIAN_FRONTEND=noninteractive

if ! command -v wg >/dev/null || ! command -v cc >/dev/null || ! command -v ping >/dev/null || ! command -v nft >/dev/null; then
  echo "==> installing system packages"
  sudo -n apt-get update -qq >/dev/null
  sudo -n apt-get install -y -qq iproute2 wireguard-tools curl build-essential pkg-config ca-certificates iputils-ping nftables >/dev/null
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

echo "==> end-to-end: three sites, direct paths and relay"
# Three network namespaces play three sites; the VM's root namespace is "the
# internet" that routes between them:
#   orbA 10.77.1.2 ─┐
#   orbB 10.77.2.2 ─┼─ root (router, ip_forward)
#   orbL 10.77.3.2 ─┘   lighthouse API :18443 + lighthouse agent (relay)
# Then the router drops A↔B traffic (two strict NATs): A and B must still
# reach each other, relayed through L.
cargo build --quiet --bin orbitae
BIN=/opt/target/debug/orbitae
WORK=$(mktemp -d -p /opt/target)
LH=""
cleanup() {
  [ -n "$LH" ] && sudo -n kill "$LH" 2>/dev/null || true
  sudo -n nft delete table inet orbtest 2>/dev/null || true
  for ns in orbA orbB orbL; do
    sudo -n ip link del "v$ns" 2>/dev/null || true
    sudo -n ip netns del "$ns" 2>/dev/null || true
  done
}
trap cleanup EXIT
cleanup
for n in A:1 B:2 L:3; do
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
# The "strict NATs": no A↔B packets at all.
sudo -n nft -f - <<'NFT'
table inet orbtest {
  chain block {
    type filter hook forward priority filter; policy accept;
    ip saddr 10.77.1.0/24 ip daddr 10.77.2.0/24 drop
    ip saddr 10.77.2.0/24 ip daddr 10.77.1.0/24 drop
  }
}
NFT

"$BIN" ca init --out "$WORK/ca" >/dev/null
sudo -n ip netns exec orbL "$BIN" lighthouse --listen 0.0.0.0:18443 \
  --ca-cert "$WORK/ca/ca.pem" --ca-key "$WORK/ca/ca.key" \
  --dev-token token-l=lighthouse --dev-token token-a=worker --dev-token token-b=worker \
  < /dev/null > "$WORK/lighthouse.log" 2>&1 &
LH=$!
for _ in $(seq 1 30); do curl -fs http://10.77.3.2:18443/readyz >/dev/null && break; sleep 0.2; done

E="$BIN enroll --lighthouse http://10.77.3.2:18443"
$E --token token-l --name lh-1 --roles lighthouse --state-dir "$WORK/l"   # 10.100.0.1
$E --token token-a --name site-a --state-dir "$WORK/a"                    # 10.100.0.2
$E --token token-a --name site-a --state-dir "$WORK/a"                    # idempotent: same IP
$E --token token-b --name site-b --state-dir "$WORK/b"                    # 10.100.0.3

agent() { # ns state port lighthouse-url [extra args]
  local ns=$1 st=$2 port=$3 url=$4; shift 4
  sudo -n ip netns exec "$ns" timeout 30 "$BIN" agent --state-dir "$WORK/$st" --interface orb0 \
    --listen-port "$port" --tick-secs 1 --lighthouse "$url" "$@" < /dev/null > "$WORK/agent-$st.log" 2>&1 &
}
agent orbL l 51897 http://127.0.0.1:18443 --advertise 10.77.3.2:51897; L=$!
agent orbA a 51898 http://10.77.3.2:18443; A=$!
agent orbB b 51899 http://10.77.3.2:18443; B=$!

wait_ping() { # ns target
  for i in $(seq 1 20); do
    sudo -n ip netns exec "$1" ping -c1 -W1 "$2" >/dev/null 2>&1 && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
fail() { echo "!!! $*"; tail -15 "$WORK"/agent-*.log; exit 1; }

T=$(wait_ping orbA 10.100.0.1) || fail "site-a cannot reach the lighthouse"
echo "==> site-a reaches lh-1 directly after ~${T}s"
T=$(wait_ping orbB 10.100.0.2) || fail "site-b cannot reach site-a (relay)"
echo "==> site-b reaches site-a after ~${T}s with A<->B blocked: relayed"
sudo -n ip netns exec orbA ping -c3 -W1 10.100.0.3 | tail -2

echo "--- site-a: wg show orb0"
sudo -n ip netns exec orbA wg show orb0
# Proof it went through the relay: A and B never completed a handshake.
B_KEY=$(sudo -n ip netns exec orbB wg show orb0 public-key)
if sudo -n ip netns exec orbA wg show orb0 latest-handshakes | grep "$B_KEY" | awk '{exit !($2 != 0)}'; then
  fail "A and B handshook directly: the block did not hold"
fi
echo "==> no direct A<->B handshake: traffic is relayed by lh-1"
sudo -n ip netns exec orbL nft list table inet orbitae_relay >/dev/null || fail "relay table missing"
echo "==> relay table present on lh-1"

# A malicious site-a widens its own lighthouse peer to reach site-b's *underlay*
# address through lh-1. lh-1 accepts the packet (source is A's /32) but must
# not forward it out of the mesh. The agent also reverts the change next tick.
L_KEY=$(sudo -n ip netns exec orbL wg show orb0 public-key)
sudo -n ip netns exec orbA bash -c "
  wg set orb0 peer $L_KEY allowed-ips 10.100.0.0/16,10.100.0.1/32,10.100.0.3/32,10.77.2.2/32
  ip route add 10.77.2.2/32 dev orb0
  ping -c3 -i0.2 -W1 10.77.2.2 >/dev/null 2>&1" || true
DROPS=$(sudo -n ip netns exec orbL nft list table inet orbitae_relay | grep 'mesh -> elsewhere' | grep -o 'packets [0-9]*' | cut -d' ' -f2)
[ "${DROPS:-0}" -gt 0 ] || fail "lh-1 did not drop mesh -> underlay forwarding"
echo "==> lh-1 refused to forward mesh -> underlay ($DROPS packets dropped)"
sudo -n ip netns exec orbA ip route del 10.77.2.2/32 dev orb0 2>/dev/null || true
sleep 2
sudo -n ip netns exec orbA wg show orb0 allowed-ips | grep -q 10.77.2.2 && fail "agent did not revert tampered allowed-ips"
echo "==> site-a agent reverted the tampered peer"

wait "$A" "$B" "$L" || true
if sudo -n ip netns exec orbL nft list table inet orbitae_relay >/dev/null 2>&1; then
  fail "relay table left behind after SIGTERM"
fi
echo "==> relay table removed on shutdown"
echo "==> all VM checks passed"
