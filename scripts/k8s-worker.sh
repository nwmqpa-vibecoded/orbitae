#!/usr/bin/env bash
# Join a Debian host (here: the Kiri machine, a privileged container behind
# NAT) to the Kubernetes cluster as a worker, over the orbitae mesh.
#
#   sudo scripts/k8s-worker.sh <join-config.yaml>
#   sudo scripts/k8s-worker.sh               # already joined: boot settings only
#
# Prerequisites: the orbitae agent runs as a service (wg0 has a mesh IP; see
# scripts/install-agent.sh). Re-running on a joined node (re)applies the
# settings that must survive a reboot: DNS for the kubelet, sysctls, the
# kubelet starting after wg0. The join config (a kubeadm JoinConfiguration with a bootstrap token) is made by
# scripts/k8s-test.sh on the seed control plane.
set -euo pipefail
# Files we create must be world-readable whatever the caller's umask (apt
# reads keyrings as the unprivileged _apt user).
umask 022
join=${1:-}
K8S_MINOR=${K8S_MINOR:-v1.37}
API_HOST=${API_HOST:-k8s-api.orbitae.internal}
API_ADDR=${API_ADDR:-10.100.0.1}

[[ $(id -u) = 0 ]] || { echo "run as root" >&2; exit 1; }
meshIp=$(ip -4 -o addr show dev wg0 | awk '{print $4}' | cut -d/ -f1)
[[ -n $meshIp ]] || { echo 'wg0 has no address: start the orbitae agent' >&2; exit 1; }

if [[ ! -e /etc/kubernetes/kubelet.conf ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl gpg ca-certificates conntrack socat ethtool iptables ebtables jq >/dev/null
  install -d -m 755 /etc/apt/keyrings
  curl -fsSL "https://pkgs.k8s.io/core:/stable:/$K8S_MINOR/deb/Release.key" |
    gpg --batch --yes --dearmor -o /etc/apt/keyrings/kubernetes.gpg
  echo "deb [signed-by=/etc/apt/keyrings/kubernetes.gpg] https://pkgs.k8s.io/core:/stable:/$K8S_MINOR/deb/ /" \
    >/etc/apt/sources.list.d/kubernetes.list
  curl -fsSL "https://download.opensuse.org/repositories/isv:/cri-o:/stable:/$K8S_MINOR/deb/Release.key" |
    gpg --batch --yes --dearmor -o /etc/apt/keyrings/cri-o.gpg
  echo "deb [signed-by=/etc/apt/keyrings/cri-o.gpg] https://download.opensuse.org/repositories/isv:/cri-o:/stable:/$K8S_MINOR/deb/ /" \
    >/etc/apt/sources.list.d/cri-o.list
  apt-get update -qq
  apt-get install -y -qq cri-o kubelet kubeadm kubectl >/dev/null

  # In a container whose root is overlayfs (Kiri, Docker), overlay-on-overlay
  # doesn't mount: fall back to vfs (full copies; slow, disk-hungry).
  if [[ $(findmnt -no FSTYPE -T /var/lib) == overlay ]]; then
    install -d /etc/containers/storage.conf.d
    printf '[storage]\ndriver = "vfs"\n' >/etc/containers/storage.conf.d/10-vfs.conf
  fi
  # Flannel owns pod networking.
  rm -f /etc/cni/net.d/*crio* /etc/cni/net.d/*bridge* /etc/cni/net.d/*loopback*
  systemctl enable --now crio
fi

grep -q " $API_HOST\$\$" /etc/hosts || echo "$API_ADDR $API_HOST" >>/etc/hosts

# Everything below must survive a reboot: written as config, applied now.
# The cluster's kubelet config points at resolved's upstream list; without
# resolved, link it to /etc/resolv.conf (recreated in /run at every boot).
if ! systemctl is-active -q systemd-resolved; then
  echo 'L+ /run/systemd/resolve/resolv.conf - - - - /etc/resolv.conf' >/etc/tmpfiles.d/orbitae-k8s-resolv.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/orbitae-k8s-resolv.conf
fi
# Kernel modules for pods (bridge filtering, overlay storage, flannel's
# VXLAN), loaded at every boot before the sysctls below. A container (Kiri,
# Docker) can't load modules: they must come from the host kernel.
if ! systemd-detect-virt -c -q; then
  printf 'br_netfilter\noverlay\nvxlan\n' >/etc/modules-load.d/orbitae-k8s.conf
  modprobe -a br_netfilter overlay vxlan
fi
install -d /etc/sysctl.d
printf 'net.ipv4.ip_forward = 1\nnet.bridge.bridge-nf-call-iptables = 1\n' >/etc/sysctl.d/90-orbitae-k8s.conf
/usr/lib/systemd/systemd-sysctl /etc/sysctl.d/90-orbitae-k8s.conf # what runs at boot
# Before every kubelet start: the API host entry (containers such as Kiri
# or Docker regenerate /etc/hosts at boot), and wg0 up with its mesh IP
# (the kubelet registers with it). systemd reads `$$` as a literal `$`.
install -d /etc/systemd/system/kubelet.service.d
cat >/etc/systemd/system/kubelet.service.d/20-orbitae.conf <<EOF
[Unit]
Wants=orbitae-agent.service
After=orbitae-agent.service

[Service]
ExecStartPre=/bin/sh -c 'grep -q " $API_HOST\$\$" /etc/hosts || echo "$API_ADDR $API_HOST" >>/etc/hosts'
ExecStartPre=/bin/sh -c 'until ip -4 -o addr show dev wg0 up | grep -q inet; do sleep 2; done'
EOF
systemctl daemon-reload

if [[ -e /etc/kubernetes/kubelet.conf ]]; then
  echo "already joined"; exit 0
fi
[[ -n $join ]] || { echo "usage: $0 <join-config.yaml>" >&2; exit 1; }
sed "s/@MESH_IP@/$meshIp/; s/@NODE@/${NODE:-$(hostname)}/" "$join" >/tmp/join.yaml
trap 'rm -f /tmp/join.yaml' EXIT
kubeadm join --config /tmp/join.yaml \
  --ignore-preflight-errors=SystemVerification,Swap,FileContent--proc-sys-net-bridge-bridge-nf-call-iptables
