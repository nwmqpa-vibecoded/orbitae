# kubeadm on NixOS, over the orbitae mesh: `services.orbitae.kubernetes`.
#
# NixOS owns the packages, CRI-O, the kubelet unit and the cluster CAs;
# kubeadm owns /etc/kubernetes (leaf certificates, static pods) and
# /var/lib/kubelet, as on any distribution.
#
# - The cluster CAs (ca, front-proxy-ca, sa) are shared secrets, copied into
#   /etc/kubernetes/pki at activation. Any control plane can therefore mint a
#   short-lived admin kubeconfig, create its own bootstrap token and join:
#   every control plane runs the same units, and they are idempotent.
# - One control plane is the seed (`bootstrap = true`): it runs `kubeadm init`
#   if the API isn't answering yet, then applies the CNI. The others join.
# - Node IPs are mesh IPs (wg0): control plane, kubelets and flannel's VXLAN
#   all ride the orbitae mesh.
# - etcd is external: the lighthouses' etcd (it already runs, on the
#   underlay, so the API's storage doesn't depend on the mesh).
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.orbitae.kubernetes;
  inherit (lib) mkOption mkEnableOption types;
  isControlPlane = cfg.role == "control-plane";
  k8s = pkgs.kubernetes;
  endpoint = "${cfg.apiHost}:6443";

  flannelManifest = pkgs.runCommand "kube-flannel.yml" { } ''
    sed -e 's|"Network": "10.244.0.0/16"|"Network": "${cfg.podSubnet}"|' \
        -e 's|^        - --kube-subnet-mgr$|        - --kube-subnet-mgr\n        - --iface=${cfg.meshInterface}|' \
        ${
          pkgs.fetchurl {
            url = "https://github.com/flannel-io/flannel/releases/download/${cfg.flannelVersion}/kube-flannel.yml";
            hash = cfg.flannelHash;
          }
        } > $out
    grep -q -- '--iface=${cfg.meshInterface}' $out
  '';

  tools = [
    k8s
    pkgs.cri-tools
    pkgs.conntrack-tools
    pkgs.coreutils
    pkgs.curl
    pkgs.ebtables
    pkgs.ethtool
    pkgs.gawk
    pkgs.gnugrep
    pkgs.iproute2
    pkgs.iptables
    pkgs.jq
    pkgs.kmod
    pkgs.openssl
    pkgs.socat
    pkgs.systemd
    pkgs.util-linux
  ];

  # Shell prologue shared by the init and join units.
  prologue = ''
    set -euo pipefail
    until meshIp=$(ip -4 -j addr show dev ${cfg.meshInterface} 2>/dev/null | jq -er '.[0].addr_info[0].local'); do
      echo "waiting for ${cfg.meshInterface} (orbitae agent)"; sleep 5
    done
    apiUp() { curl -sk --fail --max-time 5 "https://${endpoint}/readyz" >/dev/null; }
  '';

  clusterConfiguration = ''
    apiVersion: kubeadm.k8s.io/v1beta4
    kind: ClusterConfiguration
    kubernetesVersion: v${k8s.version}
    clusterName: ${cfg.clusterName}
    controlPlaneEndpoint: "${endpoint}"
    certificatesDir: /etc/kubernetes/pki
    encryptionAlgorithm: ECDSA-P256
    networking:
      podSubnet: ${cfg.podSubnet}
      serviceSubnet: ${cfg.serviceSubnet}
    apiServer:
      certSANs: [${lib.concatStringsSep ", " ([ cfg.apiHost ] ++ cfg.extraCertSANs)}]
    etcd:
      external:
        endpoints: [${lib.concatStringsSep ", " cfg.etcdEndpoints}]
  '';

  kubeletConfiguration = ''
    apiVersion: kubelet.config.k8s.io/v1beta1
    kind: KubeletConfiguration
    cgroupDriver: systemd
    # NixOS runs systemd-resolved: its stub (127.0.0.53) would loop in CoreDNS.
    resolvConf: /run/systemd/resolve/resolv.conf
  '';

  kubeProxyConfiguration = ''
    apiVersion: kubeproxy.config.k8s.io/v1alpha1
    kind: KubeProxyConfiguration
    conntrack:
      maxPerCore: 0 # leave nf_conntrack_max alone (containers can't set it)
  '';
in
{
  options.services.orbitae.kubernetes = {
    enable = mkEnableOption "a kubeadm node over the orbitae mesh";
    role = mkOption {
      type = types.enum [
        "control-plane"
        "worker"
      ];
      default = "worker";
    };
    bootstrap = mkOption {
      type = types.bool;
      default = false;
      description = "Seed control plane: `kubeadm init` if the API isn't up, then apply the CNI.";
    };
    clusterName = mkOption {
      type = types.str;
      default = "orbitae";
    };
    apiHost = mkOption {
      type = types.str;
      default = "k8s-api.orbitae.internal";
      description = "controlPlaneEndpoint host (resolved through /etc/hosts to `apiAddress`).";
    };
    apiAddress = mkOption {
      type = types.str;
      description = "Mesh IP `apiHost` points at. TODO: a node-local load balancer over all control planes.";
    };
    extraCertSANs = mkOption {
      type = types.listOf types.str;
      default = [ ];
    };
    meshInterface = mkOption {
      type = types.str;
      default = config.services.orbitae.agent.interface;
    };
    podSubnet = mkOption {
      type = types.str;
      default = "10.244.0.0/16";
    };
    serviceSubnet = mkOption {
      type = types.str;
      # Not the kubeadm default 10.96.0.0/12: it contains the mesh 10.100.0.0/16.
      default = "10.112.0.0/16";
    };
    etcdEndpoints = mkOption {
      type = types.listOf types.str;
      default = [ "http://127.0.0.1:2379" ];
    };
    pkiDir = mkOption {
      type = types.str;
      description = "Root-only directory with ca.{crt,key}, front-proxy-ca.{crt,key}, sa.{key,pub}.";
    };
    flannelVersion = mkOption {
      type = types.str;
      default = "v0.28.11";
    };
    flannelHash = mkOption {
      type = types.str;
      default = "sha256-vJ5UYsjQnuedW/Kc79njGm2hCfvevDWMypV9TqAygTM=";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.bootstrap -> isControlPlane;
        message = "services.orbitae.kubernetes.bootstrap needs role = control-plane";
      }
      {
        assertion = config.services.orbitae.agent.enable;
        message = "services.orbitae.kubernetes runs over the mesh: enable services.orbitae.agent";
      }
    ];

    environment.systemPackages = [
      k8s
      pkgs.cri-tools
    ];

    boot.kernelModules = [
      "br_netfilter"
      "overlay"
      "vxlan"
    ];
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
      "net.bridge.bridge-nf-call-iptables" = 1;
      "net.bridge.bridge-nf-call-ip6tables" = 1;
    };
    networking.extraHosts = "${cfg.apiAddress} ${cfg.apiHost}";
    # Pod and VXLAN interfaces (wg0 is trusted by the agent module already).
    networking.firewall.trustedInterfaces = [
      "cni0"
      "flannel.1"
    ];
    # Pods reach other nodes' mesh IPs through this relay hub.
    services.orbitae.agent.relayAllow = [ cfg.podSubnet ];

    virtualisation.cri-o = {
      enable = true;
      settings.crio.network.plugin_dirs = lib.mkForce [
        "/opt/cni/bin" # flannel's plugin (installed by its DaemonSet)
        "${pkgs.cni-plugins}/bin"
      ];
    };
    # CRI-O's sample networks would take pods away from flannel.
    systemd.tmpfiles.rules = [ "d /opt/cni/bin 0755 root root -" ];

    # The shared CAs; kubeadm writes the leaf certificates next to them.
    environment.etc = {
      "cni/net.d/10-crio-bridge.conflist".enable = false;
      # CRI-O sets up pod loopback itself; this file would be the default
      # network for pods created before flannel writes its config.
      "cni/net.d/99-loopback.conflist".enable = false;
    }
    // lib.listToAttrs (
      map
        (f: {
          name = "kubernetes/pki/${f}";
          value = {
            source = "${cfg.pkiDir}/${f}";
            mode = if lib.hasSuffix ".key" f then "0600" else "0644";
          };
        })
        (
          [ "ca.crt" ]
          ++ lib.optionals isControlPlane [
            "ca.key"
            "front-proxy-ca.crt"
            "front-proxy-ca.key"
            "sa.key"
            "sa.pub"
          ]
        )
    );

    systemd.services.kubelet = {
      description = "Kubernetes kubelet";
      documentation = [ "https://kubernetes.io/docs/reference/command-line-tools-reference/kubelet/" ];
      wantedBy = [ "multi-user.target" ];
      after = [ "crio.service" ];
      requires = [ "crio.service" ];
      path = tools;
      serviceConfig = {
        # Idle until kubeadm has configured this node (it restarts us).
        ExecCondition = "${pkgs.bash}/bin/bash -c 'test -f /etc/kubernetes/kubelet.conf || test -f /etc/kubernetes/bootstrap-kubelet.conf'";
        EnvironmentFile = "-/var/lib/kubelet/kubeadm-flags.env";
        ExecStart = "${k8s}/bin/kubelet --config=/var/lib/kubelet/config.yaml --kubeconfig=/etc/kubernetes/kubelet.conf --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf $KUBELET_KUBEADM_ARGS";
        Restart = "always";
        RestartSec = 5;
      };
    };

    systemd.services.kubeadm-init = lib.mkIf cfg.bootstrap {
      description = "kubeadm init (seed control plane)";
      wantedBy = [ "multi-user.target" ];
      after = [
        "crio.service"
        "orbitae-agent.service"
        "etcd.service"
      ];
      path = tools;
      unitConfig.ConditionPathExists = "!/etc/kubernetes/admin.conf";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        Restart = "on-failure";
        RestartSec = 15;
      };
      startLimitIntervalSec = 0;
      script = ''
        ${prologue}
        if apiUp; then
          echo "the API already answers at ${endpoint}: joining instead"; exit 0
        fi
        cfgFile=$(mktemp); trap 'rm -f "$cfgFile"' EXIT
        cat > "$cfgFile" <<EOF
        apiVersion: kubeadm.k8s.io/v1beta4
        kind: InitConfiguration
        localAPIEndpoint:
          advertiseAddress: "$meshIp"
          bindPort: 6443
        nodeRegistration:
          name: ${config.networking.hostName}
          criSocket: unix:///var/run/crio/crio.sock
          kubeletExtraArgs:
            - name: node-ip
              value: "$meshIp"
        ---
        ${clusterConfiguration}
        ---
        ${kubeletConfiguration}
        ---
        ${kubeProxyConfiguration}
        EOF
        kubeadm init --config "$cfgFile" --skip-token-print --skip-certificate-key-print \
          --ignore-preflight-errors=SystemVerification,FileExisting-ebtables
        kubectl --kubeconfig /etc/kubernetes/admin.conf apply -f ${flannelManifest}
      '';
    };

    systemd.services.kubeadm-join = lib.mkIf isControlPlane {
      description = "kubeadm join (control plane)";
      wantedBy = [ "multi-user.target" ];
      after = [
        "crio.service"
        "orbitae-agent.service"
        "kubeadm-init.service"
      ];
      path = tools;
      unitConfig.ConditionPathExists = "!/etc/kubernetes/kubelet.conf";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        Restart = "on-failure";
        RestartSec = 15;
      };
      startLimitIntervalSec = 0;
      script = ''
        ${prologue}
        until apiUp; do echo "waiting for the API at ${endpoint}"; sleep 10; done
        work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
        cat > "$work/cluster.yaml" <<EOF
        ${clusterConfiguration}
        EOF
        # A one-hour admin credential, minted from the shared CA.
        kubeadm kubeconfig user --config "$work/cluster.yaml" --client-name "kubeadm-join:${config.networking.hostName}" \
          --org system:masters --validity-period 1h > "$work/admin.conf"
        token=$(kubeadm token create --kubeconfig "$work/admin.conf" --ttl 15m)
        caHash=$(openssl x509 -pubkey -noout -in /etc/kubernetes/pki/ca.crt | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1)
        cat > "$work/join.yaml" <<EOF
        apiVersion: kubeadm.k8s.io/v1beta4
        kind: JoinConfiguration
        nodeRegistration:
          name: ${config.networking.hostName}
          criSocket: unix:///var/run/crio/crio.sock
          kubeletExtraArgs:
            - name: node-ip
              value: "$meshIp"
        controlPlane:
          localAPIEndpoint:
            advertiseAddress: "$meshIp"
            bindPort: 6443
        discovery:
          bootstrapToken:
            token: "$token"
            apiServerEndpoint: "${endpoint}"
            caCertHashes: ["sha256:$caHash"]
        EOF
        kubeadm join --config "$work/join.yaml" \
          --ignore-preflight-errors=SystemVerification,FileExisting-ebtables,FileAvailable--etc-kubernetes-pki-ca.crt
      '';
    };
  };
}
