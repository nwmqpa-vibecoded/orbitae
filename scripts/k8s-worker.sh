#!/usr/bin/env bash
# Join a Debian host (here: the Kiri machine, a privileged container behind
# NAT) to the Kubernetes cluster as a worker, over the orbitae mesh.
#
#   sudo scripts/k8s-worker.sh <join-config.yaml>
#
# Prerequisites: the orbitae agent runs (wg0 has a mesh IP). The join config
# (a kubeadm JoinConfiguration with a bootstrap token) is made by
# scripts/k8s-test.sh on the seed control plane.
set -euo pipefail
join=${1:?join config}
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

  # The container's root is overlayfs: overlay-on-overlay doesn't mount.
  install -d /etc/containers/storage.conf.d
  printf '[storage]\ndriver = "vfs"\n' >/etc/containers/storage.conf.d/10-vfs.conf
  # Flannel owns pod networking.
  rm -f /etc/cni/net.d/*crio* /etc/cni/net.d/*bridge* /etc/cni/net.d/*loopback*
  systemctl enable --now crio
fi

grep -q " $API_HOST\$" /etc/hosts || echo "$API_ADDR $API_HOST" >>/etc/hosts
# The cluster's kubelet config points at resolved's upstream list.
if [[ ! -e /run/systemd/resolve/resolv.conf ]]; then
  install -d /run/systemd/resolve
  cp /etc/resolv.conf /run/systemd/resolve/resolv.conf
fi
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 1 >/proc/sys/net/bridge/bridge-nf-call-iptables

if [[ -e /etc/kubernetes/kubelet.conf ]]; then
  echo "already joined"; exit 0
fi
sed "s/@MESH_IP@/$meshIp/; s/@NODE@/${NODE:-$(hostname)}/" "$join" >/tmp/join.yaml
trap 'rm -f /tmp/join.yaml' EXIT
kubeadm join --config /tmp/join.yaml \
  --ignore-preflight-errors=SystemVerification,Swap,FileContent--proc-sys-net-bridge-bridge-nf-call-iptables
