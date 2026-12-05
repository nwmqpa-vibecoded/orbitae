#!/usr/bin/env bash
# Kubernetes-over-orbitae checks, against the live cluster (kubeadm control
# plane on the lighthouses, workers anywhere on the mesh).
#
#   scripts/k8s-test.sh [expected-node-count]
#   SEED=192.0.2.10 LIGHTHOUSES="192.0.2.10 192.0.2.20 192.0.2.30" scripts/k8s-test.sh 4
#
# Runs kubectl on the seed control plane over SSH. Checks:
#   1. every node Ready, with its mesh IP as InternalIP
#   2. kube-system and flannel pods Running
#   3. a probe pod on every node; pod -> pod HTTP across every node pair
#      (flannel VXLAN over wg0, relayed or direct)
#   4. from every probe: DNS (CoreDNS), a ClusterIP service on another node,
#      and the API server through the `kubernetes` service (pod -> mesh IP:
#      the lighthouses' --relay-allow path)
#   5. the lighthouses' relay table dropped nothing meanwhile
set -euo pipefail
cd "$(dirname "$0")/.."
want=${1:-}
# SEED and LIGHTHOUSES (public addresses) override deploy/hosts.nix.
seed=${SEED:-$(nix eval --raw --impure --expr \
  'let h = import ./deploy/hosts.nix; in (builtins.head (builtins.filter (x: x.seed or false) (builtins.attrValues h))).ip')}
# ssh hands one string to the remote shell: quote every argument.
kc() { ssh -o BatchMode=yes "root@$seed" "KUBECONFIG=/etc/kubernetes/admin.conf kubectl $(printf '%q ' "$@")"; }
lighthouses=${LIGHTHOUSES:-$(nix eval --raw --impure --expr \
  'builtins.concatStringsSep " " (map (h: h.ip) (builtins.attrValues (import ./deploy/hosts.nix)))')}
drops() { # total relay-table drops on every reachable lighthouse
  for ip in $lighthouses; do
    ssh -o BatchMode=yes -o ConnectTimeout=5 "root@$ip" \
      "nft list table inet orbitae_relay 2>/dev/null | grep -o 'packets [0-9]*' | awk '{s += \$2} END {print s+0}'" || echo 0
  done | awk '{s += $1} END {print s}'
}
drops_before=$(drops)
pass=0 fail=0
ok() { echo "  ok   $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL $*"; fail=$((fail + 1)); }
ns=orbitae-test

echo "== nodes"
nodes=$(kc get nodes -o jsonpath='{range .items[*]}{.metadata.name} {.status.addresses[?(@.type=="InternalIP")].address} {.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}')
while read -r name ip ready; do
  [[ $ready == True ]] && ok "$name Ready" || ko "$name not Ready"
  [[ $ip == 10.100.* ]] && ok "$name InternalIP $ip (mesh)" || ko "$name InternalIP $ip is not a mesh IP"
done <<<"$nodes"
count=$(wc -l <<<"$nodes" | tr -d ' ')
[[ -z $want || $count == "$want" ]] && ok "$count nodes" || ko "$count nodes, expected $want"

echo "== system pods"
bad=$(kc get pods -A --no-headers | awk '($1 == "kube-system" || $1 == "kube-flannel") && $4 != "Running"')
[[ -z $bad ]] && ok "kube-system and kube-flannel all Running" || ko "not running: $bad"

echo "== probes"
kc delete namespace "$ns" --ignore-not-found --wait=true >/dev/null
kc create namespace "$ns" >/dev/null
# One probe per node (DaemonSet tolerating the control-plane taint), serving
# its node name over HTTP; a ClusterIP service in front.
kc apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: probe, namespace: $ns}
spec:
  selector: {matchLabels: {app: probe}}
  template:
    metadata: {labels: {app: probe}}
    spec:
      tolerations: [{operator: Exists}]
      containers:
        - name: probe
          image: docker.io/library/busybox:1.37
          env: [{name: NODE, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}]
          command: [sh, -c, 'mkdir -p /www && echo "\$NODE" > /www/index.html && exec httpd -f -p 8080 -h /www']
---
apiVersion: v1
kind: Service
metadata: {name: probe, namespace: $ns}
spec:
  selector: {app: probe}
  ports: [{port: 80, targetPort: 8080}]
EOF
if kc -n "$ns" rollout status ds/probe --timeout=300s >/dev/null; then ok "probe on every node"; else ko "probes not ready"; fi
probes=$(kc -n "$ns" get pods -l app=probe -o jsonpath='{range .items[*]}{.metadata.name} {.spec.nodeName} {.status.podIP}{"\n"}{end}')

echo "== pod -> pod (every pair)"
while read -r pod node _; do
  while read -r _ tnode tip; do
    [[ $node == "$tnode" ]] && continue
    # HTTP, not ping: CRI-O's default capabilities leave out NET_RAW.
    got=$(kc -n "$ns" exec "$pod" -- wget -qO- -T 5 "http://$tip:8080/" </dev/null 2>/dev/null || true)
    if [[ $got == "$tnode" ]]; then
      ok "$node -> $tnode ($tip)"
    else
      ko "$node -> $tnode ($tip): got '$got'"
    fi
  done <<<"$probes"
done <<<"$probes"

echo "== DNS, services, API"
while read -r pod node _; do
  if kc -n "$ns" exec "$pod" -- nslookup kubernetes.default.svc.cluster.local </dev/null >/dev/null 2>&1; then
    ok "$node: DNS"
  else
    ko "$node: DNS"
  fi
  # Several tries: kube-proxy balances randomly, so collect which nodes answered.
  seen=$(for _ in 1 2 3 4 5 6 7 8; do kc -n "$ns" exec "$pod" -- wget -qO- -T 3 http://probe/ </dev/null 2>/dev/null || true; done | sort -u | tr '\n' ' ')
  [[ -n $seen ]] && ok "$node: service answered by: $seen" || ko "$node: service unreachable"
  code=$(kc -n "$ns" exec "$pod" -- sh -c 'wget -qS -T 5 --no-check-certificate -O /dev/null https://kubernetes.default.svc/readyz 2>&1 | awk "/HTTP\//{print \$2}" | tail -1' </dev/null || true)
  # 200 if anonymous /readyz is allowed, 401/403 otherwise: either way we reached it.
  [[ $code =~ ^(200|401|403)$ ]] && ok "$node: API via service (HTTP $code)" || ko "$node: API via service unreachable"
done <<<"$probes"

echo "== relay"
drops_after=$(drops)
[[ $drops_after == "$drops_before" ]] && ok "no relay-table drops ($drops_after total)" ||
  ko "relay table dropped $((drops_after - drops_before)) packets: a pod network missing from --relay-allow?"

kc delete namespace "$ns" --wait=false >/dev/null
echo "== $pass passed, $fail failed"
[[ $fail == 0 ]]
