#!/usr/bin/env bash
# Runs INSIDE the Kiri VM (called by scripts/vm-test.sh). See that file.
set -euo pipefail
# Never `... | grep -q` under pipefail: grep -q exits on the first match, the
# writer may then die of SIGPIPE, and pipefail turns a match into a failure.
REPO="$1"
BIN_OVERRIDE="${2:-}"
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

echo "==> end-to-end: sites behind NATs, a public lighthouse"
# Network namespaces; the VM's root namespace is "the internet" (a router).
#
#   siteA 192.168.1.2 ── natA (cone NAT, rewrites port 51898→40001) 10.77.1.2 ─┐
#   siteB 192.168.2.2 ── natB (cone NAT, rewrites port 51899→40002) 10.77.2.2 ─┼─ root
#   siteC 192.168.3.2 ── natC (symmetric NAT: random port per flow) 10.77.3.2 ─┤
#   orbL  10.77.4.2 (public): lighthouse API :18443 (HTTPS) + lighthouse agent ─┘
#
# Expected: A<->B go direct, which needs the lighthouse's WireGuard-observed
# ports (the announced 51898/51899 are wrong outside the NATs). A<->C can't be
# punched through a symmetric NAT: relayed by lh-1.
if [ -n "$BIN_OVERRIDE" ]; then
  BIN="$BIN_OVERRIDE"
  echo "--- using $BIN ($("$BIN" --version))"
else
  cargo build --quiet --bin orbitae
  BIN=/opt/target/debug/orbitae
fi
WORK=$(mktemp -d -p /opt/target)
NSS="siteA siteB siteC natA natB natC orbL"
LH=""
cleanup() {
  [ -n "$LH" ] && sudo -n sh -c "kill $LH" 2>/dev/null || true
  for l in vnatA vnatB vnatC vorbL; do sudo -n ip link del "$l" 2>/dev/null || true; done
  for ns in $NSS; do sudo -n ip netns del "$ns" 2>/dev/null || true; done
}
trap cleanup EXIT
cleanup
for ns in $NSS; do sudo -n ip netns add "$ns"; sudo -n ip -n "$ns" link set lo up; done
echo 1 | sudo -n tee /proc/sys/net/ipv4/ip_forward >/dev/null

uplink() { # ns i: root 10.77.i.1 <-> ns eth0 10.77.i.2
  sudo -n ip link add "v$1" type veth peer name eth0 netns "$1"
  sudo -n ip addr add "10.77.$2.1/24" dev "v$1"
  sudo -n ip link set "v$1" up
  sudo -n ip -n "$1" addr add "10.77.$2.2/24" dev eth0
  sudo -n ip -n "$1" link set eth0 up
  sudo -n ip -n "$1" route add default via "10.77.$2.1"
}
site() { # letter i udp-snat-rule
  local nat=nat$1 site=site$1 i=$2
  uplink "$nat" "$i"
  sudo -n ip link add lan0 netns "$nat" type veth peer name eth0 netns "$site"
  sudo -n ip -n "$nat" addr add "192.168.$i.1/24" dev lan0
  sudo -n ip -n "$nat" link set lan0 up
  sudo -n ip -n "$site" addr add "192.168.$i.2/24" dev eth0
  sudo -n ip -n "$site" link set eth0 up
  sudo -n ip -n "$site" route add default via "192.168.$i.1"
  sudo -n ip netns exec "$nat" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  # Outbound NAT, and a firewall dropping unsolicited inbound packets like a
  # real home router. The drop matters: a dropped packet's conntrack entry is
  # never committed. Without it, a peer's early punch packet would claim the
  # tuple our own outbound flow to that peer needs.
  sudo -n ip netns exec "$nat" nft -f - <<NFT
table inet fw {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "eth0" ct state new drop
  }
}
table ip nat {
  chain post {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" meta l4proto udp $3
    oifname "eth0" masquerade
  }
}
NFT
}
site A 1 "snat to 10.77.1.2:40001"
site B 2 "snat to 10.77.2.2:40002"
site C 3 "snat to 10.77.3.2:41000-41999 fully-random"
uplink orbL 4

"$BIN" ca init --out "$WORK/ca" >/dev/null
"$BIN" tls self-signed --out "$WORK/tls" --name 10.77.4.2 --name 127.0.0.1 >/dev/null
sudo -n ip netns exec orbL "$BIN" lighthouse --listen 0.0.0.0:18443 \
  --tls-cert "$WORK/tls/tls.crt" --tls-key "$WORK/tls/tls.key" \
  --ca-cert "$WORK/ca/ca.pem" --ca-key "$WORK/ca/ca.key" \
  --dev-token token-l=lighthouse --dev-token token-a=worker \
  --dev-token token-b=worker --dev-token token-c=worker --cert-validity-secs 40 \
  < /dev/null > "$WORK/lighthouse.log" 2>&1 &
LH=$!
CURL="curl -fs --cacert $WORK/tls/ca.pem"
for _ in $(seq 1 30); do $CURL https://10.77.4.2:18443/readyz >/dev/null && break; sleep 0.2; done

T0=$(date +%s)   # certificates below live 40s (+5 min backdating for clock skew)
# A join token must never go over plain HTTP to a remote host by accident.
if "$BIN" enroll --lighthouse http://10.77.4.2:18443 --token token-a --name x \
    --state-dir "$WORK/x" > "$WORK/plain.log" 2>&1 || true; grep -q "refusing to send the join token" "$WORK/plain.log"; then
  echo "==> plain-HTTP enrolment to a remote lighthouse refused by the client"
else
  cat "$WORK/plain.log"; echo "!!! plain-HTTP enrolment was not refused"; exit 1
fi
# HTTPS from here on; enrol pins the lighthouse CA and saves it for the agent.
E="$BIN enroll --lighthouse https://10.77.4.2:18443 --lighthouse-ca $WORK/tls/ca.pem"
$E --token token-l --name lh-1 --roles lighthouse --state-dir "$WORK/l"   # 10.100.0.1
$E --token token-a --name site-a --state-dir "$WORK/a"                    # 10.100.0.2
$E --token token-a --name site-a --state-dir "$WORK/a"                    # idempotent: same IP
$E --token token-b --name site-b --state-dir "$WORK/b"                    # 10.100.0.3
$E --token token-c --name site-c --state-dir "$WORK/c"                    # 10.100.0.4
# Manual renewal (no token): same IP, new certificate. TLS CA from the state dir.
"$BIN" renew --lighthouse https://10.77.4.2:18443 --state-dir "$WORK/a"

agent() { # ns state port lighthouse-url [extra args]
  local ns=$1 st=$2 port=$3 url=$4; shift 4
  sudo -n ip netns exec "$ns" timeout 75 "$BIN" agent --state-dir "$WORK/$st" --interface orb0 \
    --listen-port "$port" --tick-secs 1 --lighthouse "$url" --renew-before-secs 30 "$@" < /dev/null > "$WORK/agent-$st.log" 2>&1 &
}
agent orbL  l 51897 https://127.0.0.1:18443 --advertise 10.77.4.2:51897; L=$!
agent siteA a 51898 https://10.77.4.2:18443; A=$!
agent siteB b 51899 https://10.77.4.2:18443; B=$!
agent siteC c 51900 https://10.77.4.2:18443; C=$!

fail() {
  echo "!!! $*"
  sudo -n ip netns exec siteA wg show orb0 2>/dev/null || true
  echo "--- lighthouse observations: $($CURL https://10.77.4.2:18443/v1/peers | grep -o '"observations":\[[^]]*\]' | tr ',' '\n' | grep -c '"' || true)"
  tail -n 15 "$WORK"/agent-*.log
  exit 1
}
wait_ping() { # ns target
  for i in $(seq 1 25); do
    sudo -n ip netns exec "$1" ping -c1 -W1 "$2" >/dev/null 2>&1 && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
# Seconds since A last handshook with the peer whose key is $1 (0 = never).
handshake() { sudo -n ip netns exec siteA wg show orb0 latest-handshakes | awk -v k="$1" '$1==k {print $2}'; }
key() { # waits for the agent to bring orb0 up
  for _ in $(seq 1 50); do
    sudo -n ip netns exec "$1" wg show orb0 public-key 2>/dev/null && return 0
    sleep 0.2
  done
  fail "no orb0 in $1"
}
B_KEY=$(key siteB) && C_KEY=$(key siteC) && L_KEY=$(key orbL) || exit 1

T=$(wait_ping siteA 10.100.0.1) || fail "site-a cannot reach the lighthouse"
echo "==> site-a reaches lh-1 through its NAT after ~${T}s"

# A<->B: direct, via the lighthouse-observed (rewritten) ports.
DIRECT=""
for i in $(seq 1 30); do
  if [ "$(handshake "$B_KEY")" != "0" ] && \
     sudo -n ip netns exec siteA wg show orb0 allowed-ips | grep "$B_KEY" | grep 10.100.0.3/32 >/dev/null; then
    DIRECT=$i; break
  fi
  sleep 1
done
[ -n "$DIRECT" ] || fail "site-a and site-b did not go direct"
EP=$(sudo -n ip netns exec siteA wg show orb0 endpoints | awk -v k="$B_KEY" '$1==k {print $2}')
echo "==> site-a <-> site-b direct after ~${DIRECT}s, endpoint $EP (natB's rewritten port)"
[ "$EP" = "10.77.2.2:40002" ] || fail "unexpected endpoint for site-b: $EP"
sudo -n ip netns exec siteA ping -c2 -W1 10.100.0.3 | tail -1

# A<->C: symmetric NAT, must be relayed.
T=$(wait_ping siteA 10.100.0.4) || fail "site-a cannot reach site-c (relay)"
echo "==> site-a reaches site-c (symmetric NAT) after ~${T}s"
[ "$(handshake "$C_KEY")" = "0" ] || fail "A and C handshook directly through a symmetric NAT?"
echo "==> no direct A<->C handshake: relayed by lh-1"

echo "--- site-a: wg show orb0"
sudo -n ip netns exec siteA wg show orb0
sudo -n ip netns exec orbL nft list table inet orbitae_relay >/dev/null || fail "relay table missing"
echo "==> relay table present on lh-1"

# A malicious site-a widens its own lighthouse peer to reach natC's public
# (underlay) address through lh-1. lh-1 accepts the packet (source is A's /32)
# but must not forward it out of the mesh. The agent also reverts the change.
sudo -n ip netns exec siteA bash -c "
  wg set orb0 peer $L_KEY allowed-ips 10.100.0.0/16,10.100.0.1/32,10.100.0.4/32,10.77.3.2/32
  ip route add 10.77.3.2/32 dev orb0
  ping -c3 -i0.2 -W1 10.77.3.2 >/dev/null 2>&1" || true
DROPS=$(sudo -n ip netns exec orbL nft list table inet orbitae_relay | grep 'mesh -> elsewhere' | grep -o 'packets [0-9]*' | cut -d' ' -f2)
[ "${DROPS:-0}" -gt 0 ] || fail "lh-1 did not drop mesh -> underlay forwarding"
echo "==> lh-1 refused to forward mesh -> underlay ($DROPS packets dropped)"
sudo -n ip netns exec siteA ip route del 10.77.3.2/32 dev orb0 2>/dev/null || true
sleep 2
sudo -n ip netns exec siteA wg show orb0 allowed-ips | grep 10.77.3.2 >/dev/null && fail "agent did not revert tampered allowed-ips"
echo "==> site-a agent reverted the tampered peer"

echo "==> renewal: certificates live 40s and agents renew 30s before expiry"
until [ "$(date +%s)" -ge $((T0 + 55)) ]; do sleep 1; done
for st in l a b c; do
  n=$(grep -c "certificate renewed" "$WORK/agent-$st.log" || true)
  [ "$n" -ge 2 ] || fail "agent $st renewed only $n time(s)"
  printf '%s ' "$st:$n"
done
echo "renewals"
# Every certificate issued at enrolment expired >10s ago; the mesh runs on
# renewed ones: direct A<->B, relayed A<->C.
sudo -n ip netns exec siteA ping -c2 -W1 10.100.0.3 >/dev/null || fail "A<->B broken after certificates rolled over"
sudo -n ip netns exec siteA ping -c2 -W1 10.100.0.4 >/dev/null || fail "A<->C broken after certificates rolled over"
[ "$(handshake "$B_KEY")" != "0" ] || fail "A<->B no longer direct"
grep -q "dropping invalid" "$WORK"/agent-*.log && fail "agents saw invalid records/observations during rollover"
echo "==> mesh still up on renewed certificates (direct and relayed), no invalid records seen"

wait "$A" "$B" "$C" "$L" || true
if sudo -n ip netns exec orbL nft list table inet orbitae_relay >/dev/null 2>&1; then
  fail "relay table left behind after SIGTERM"
fi
echo "==> relay table removed on shutdown"

# Certificate rotation on the lighthouse API: new files + SIGHUP, no restart.
"$BIN" tls self-signed --out "$WORK/tls2" --name 10.77.4.2 --name 127.0.0.1 >/dev/null
cp "$WORK/tls2/tls.crt" "$WORK/tls/tls.crt"; cp "$WORK/tls2/tls.key" "$WORK/tls/tls.key"
sudo -n sh -c "kill -HUP $LH"
sleep 1
curl -fs --cacert "$WORK/tls2/ca.pem" https://10.77.4.2:18443/readyz >/dev/null || fail "new TLS certificate not served after SIGHUP"
curl -fs --cacert "$WORK/tls/ca.pem" https://10.77.4.2:18443/readyz >/dev/null 2>&1 && fail "old TLS certificate still served after SIGHUP"
echo "==> lighthouse TLS certificate reloaded on SIGHUP"
echo "==> all VM checks passed"
