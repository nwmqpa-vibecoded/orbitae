#!/usr/bin/env bash
# Install the orbitae agent as a persistent systemd service on a non-NixOS
# host (Debian & co.); the NixOS module does the same with services.orbitae.
#
#   sudo scripts/install-agent.sh <lighthouse-url,...> [orbitae-binary] [extra agent args...]
#
# The node must be enrolled already (/var/lib/orbitae/node.pem; `orbitae
# enroll`), or the service waits for it. Re-running is safe: it replaces the
# binary and unit, and a restart keeps wg0 and its WireGuard sessions.
set -euo pipefail
lighthouses=${1:?lighthouse URLs, comma-separated}
bin=${2:-/usr/local/bin/orbitae}
shift $(($# < 2 ? $# : 2))
[[ $(id -u) = 0 ]] || { echo "run as root" >&2; exit 1; }

if [[ $bin != /usr/local/bin/orbitae ]]; then
  install -m 755 "$bin" /usr/local/bin/orbitae
fi
[[ -x /usr/local/bin/orbitae ]] || { echo "no /usr/local/bin/orbitae" >&2; exit 1; }
command -v nft >/dev/null || echo "warning: nftables not installed (needed on relay hubs)" >&2

extra=""
for a in "$@"; do extra+=" $(printf '%q' "$a")"; done
cat >/etc/systemd/system/orbitae-agent.service <<EOF
[Unit]
Description=orbitae mesh agent
Wants=network-online.target
After=network-online.target

[Service]
Environment=RUST_LOG=info
# Wait for enrolment's certificate.
ExecStartPre=/bin/sh -c 'until test -e /var/lib/orbitae/node.pem; do sleep 5; done'
TimeoutStartSec=infinity
ExecStart=/usr/local/bin/orbitae agent --state-dir /var/lib/orbitae --lighthouse $lighthouses$extra
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

# A transient unit of the same name (`systemd-run --unit=orbitae-agent`)
# shadows the file: stop it first (wg0 stays up meanwhile).
if [[ -e /run/systemd/transient/orbitae-agent.service ]]; then
  systemctl stop orbitae-agent
fi
systemctl daemon-reload
systemctl enable orbitae-agent >/dev/null
systemctl restart orbitae-agent
echo "orbitae-agent: $(systemctl is-active orbitae-agent), enabled"
