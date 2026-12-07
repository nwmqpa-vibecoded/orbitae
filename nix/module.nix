# NixOS module: `services.orbitae`.
#
#   lighthouse  the enrolment/registry API (needs the mesh CA key, an etcd)
#   enroll      first-boot enrolment (oneshot; skipped once node.pem exists)
#   agent       wg0 + paths; a `lighthouse` certificate makes it a relay hub
#
# Secrets (CA key, TLS key, join token) are paths read at runtime, never
# store paths: put them on the machine out of band.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.orbitae;
  inherit (lib)
    mkEnableOption
    mkOption
    mkIf
    mkMerge
    types
    optionals
    escapeShellArgs
    ;
  bin = lib.getExe cfg.package;
  stateDir = "/var/lib/orbitae";
in
{
  options.services.orbitae = {
    package = mkOption {
      type = types.package;
      default = pkgs.orbitae;
      defaultText = lib.literalExpression "pkgs.orbitae";
    };

    pool = mkOption {
      type = types.str;
      default = "10.100.0.0/16";
      description = "Mesh address pool (lighthouse allocations, agent routes).";
    };

    lighthouse = {
      enable = mkEnableOption "the orbitae lighthouse API";
      listen = mkOption {
        type = types.str;
        default = "0.0.0.0:8443";
      };
      caCert = mkOption {
        type = types.str;
        description = "Path to the mesh CA certificate (readable by a dynamic user).";
      };
      caKey = mkOption {
        type = types.str;
        description = "Path to the mesh CA private key (not copied to the store).";
      };
      meshDomain = mkOption {
        type = types.str;
        default = "mesh.nebulis.internal";
      };
      certDays = mkOption {
        type = types.ints.positive;
        default = 30;
      };
      etcd = mkOption {
        type = types.listOf types.str;
        default = [ "http://127.0.0.1:2379" ];
      };
      gossip = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Other lighthouses' API URLs.";
      };
      gossipDiscover = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Also gossip with every lighthouse in the registry, at its mesh IP
          (`https://<mesh-ip>:<port of listen>`): no static peer list. Their
          TLS certificates must name their mesh IP.
        '';
      };
      gossipCa = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      gossipEndpoints = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = ''
          Load-balanced endpoints in front of every lighthouse (e.g. a
          Cloudflare tunnel) to pull from too, verified against the public web
          roots: a new lighthouse finds the others through them.
        '';
      };
      enrollRateLimit = mkOption {
        type = types.ints.unsigned;
        default = 30;
        description = ''
          Requests per minute and client address for the endpoints that check
          a secret (enrolment, token minting); 0 turns the limit off. Behind a
          gateway the client is the one in `X-Forwarded-For`.
        '';
      };
      adminTokenFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          Root-only file holding the admin token that enables
          `POST /v1/tokens` (mint join tokens remotely).
        '';
      };
      tlsCert = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      tlsKey = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      trustedProxies = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      openFirewall = mkOption {
        type = types.bool;
        default = false;
      };
      metricsListen = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "0.0.0.0:9586";
        description = ''
          Serve Prometheus metrics on this address (`/metrics`). No firewall
          port is opened: scrape over the mesh, or open it yourself.
        '';
      };
      extraArgs = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
    };

    enroll = {
      enable = mkEnableOption "first-boot enrolment";
      lighthouse = mkOption {
        type = types.str;
        description = "Lighthouse URL to enrol with.";
      };
      name = mkOption {
        type = types.str;
        default = config.networking.hostName;
      };
      roles = mkOption {
        type = types.listOf types.str;
        default = [ "worker" ];
      };
      tokenFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          File holding a one-time join token. When null on a lighthouse, a
          token is minted in etcd (`orbitae token add`): lighthouses are
          trusted with etcd anyway.
        '';
      };
      lighthouseCa = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
    };

    agent = {
      enable = mkEnableOption "the orbitae node agent";
      lighthouses = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      interface = mkOption {
        type = types.str;
        default = "wg0";
      };
      listenPort = mkOption {
        type = types.port;
        default = 51830;
      };
      mtu = mkOption {
        type = types.ints.positive;
        default = 1420;
      };
      advertise = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      lighthouseCa = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      relayAllow = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Relay hubs: prefixes (a pod network) the mesh may forward to and from.";
      };
      openFirewall = mkOption {
        type = types.bool;
        default = true;
      };
      metricsListen = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "0.0.0.0:9587";
        description = ''
          Serve Prometheus metrics on this address (`/metrics`). No firewall
          port is opened: scrape over the mesh, or open it yourself.
        '';
      };
      extraArgs = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
    };
  };

  config = mkMerge [
    (mkIf (cfg.lighthouse.enable || cfg.enroll.enable || cfg.agent.enable) {
      environment.systemPackages = [ cfg.package ];
      systemd.tmpfiles.rules = [ "d ${stateDir} 0700 root root -" ];
    })

    (mkIf cfg.lighthouse.enable (
      let
        l = cfg.lighthouse;
        args = [
          "lighthouse"
          "--listen"
          l.listen
          "--ca-cert"
          l.caCert
          "--ca-key"
          "%d/ca.key"
          "--mesh-domain"
          l.meshDomain
          "--pool"
          cfg.pool
          "--cert-days"
          (toString l.certDays)
          "--store"
          "etcd"
          "--etcd"
          (lib.concatStringsSep "," l.etcd)
        ]
        ++ lib.concatMap (g: [
          "--gossip"
          g
        ]) l.gossip
        ++ optionals l.gossipDiscover [
          "--gossip-discover"
          "--gossip-port"
          (toString port)
        ]
        ++ optionals (l.gossipCa != null) [
          "--gossip-ca"
          l.gossipCa
        ]
        ++ lib.concatMap (e: [
          "--gossip-endpoint"
          e
        ]) l.gossipEndpoints
        ++ [
          "--enroll-rate-limit"
          (toString l.enrollRateLimit)
        ]
        ++ optionals (l.adminTokenFile != null) [
          "--admin-token-file"
          "%d/admin.token"
        ]
        ++ optionals (l.tlsCert != null) [
          "--tls-cert"
          l.tlsCert
          "--tls-key"
          "%d/tls.key"
        ]
        ++ lib.concatMap (p: [
          "--trusted-proxy"
          p
        ]) l.trustedProxies
        ++ optionals (l.metricsListen != null) [
          "--metrics-listen"
          l.metricsListen
        ]
        ++ l.extraArgs;
        port = lib.toInt (lib.last (lib.splitString ":" l.listen));
      in
      {
        assertions = [
          {
            assertion = (l.tlsCert == null) == (l.tlsKey == null);
            message = "services.orbitae.lighthouse: set both tlsCert and tlsKey, or neither";
          }
        ];
        systemd.services.orbitae-lighthouse = {
          description = "orbitae lighthouse API";
          wantedBy = [ "multi-user.target" ];
          after = [
            "network-online.target"
            "etcd.service"
          ];
          wants = [ "network-online.target" ];
          environment.RUST_LOG = "info";
          serviceConfig = {
            ExecStart = "${bin} ${escapeShellArgs args}";
            ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
            Restart = "always";
            RestartSec = 5;
            DynamicUser = true;
            # Root-only secrets reach the dynamic user as credentials (%d).
            # A credential is a copy: after replacing the TLS key, restart
            # (SIGHUP would re-read the old copy).
            LoadCredential = [
              "ca.key:${l.caKey}"
            ]
            ++ optionals (l.tlsKey != null) [ "tls.key:${l.tlsKey}" ]
            ++ optionals (l.adminTokenFile != null) [ "admin.token:${l.adminTokenFile}" ];
            NoNewPrivileges = true;
            ProtectSystem = "strict";
            ProtectHome = true;
            PrivateTmp = true;
            RestrictAddressFamilies = [
              "AF_INET"
              "AF_INET6"
              "AF_UNIX"
            ];
          };
        };
        networking.firewall.allowedTCPPorts = mkIf l.openFirewall [ port ];
      }
    ))

    (mkIf cfg.enroll.enable (
      let
        e = cfg.enroll;
        lh = cfg.lighthouse;
        mint = e.tokenFile == null;
      in
      {
        assertions = [
          {
            assertion = e.tokenFile != null || lh.enable;
            message = "services.orbitae.enroll.tokenFile is required on non-lighthouse nodes";
          }
        ];
        systemd.services.orbitae-enroll = {
          description = "orbitae first-boot enrolment";
          wantedBy = [ "multi-user.target" ];
          # Minting needs the local lighthouse (and its etcd); with a token
          # file we enrol elsewhere, before any local lighthouse can run
          # (a lighthouse joining etcd needs the mesh first).
          after = [ "network-online.target" ] ++ optionals (lh.enable && mint) [ "orbitae-lighthouse.service" ];
          wants = [ "network-online.target" ];
          unitConfig.ConditionPathExists = "!${stateDir}/node.pem";
          # Retries until the lighthouse (and its etcd majority) answers.
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            Restart = "on-failure";
            RestartSec = 10;
          };
          startLimitIntervalSec = 0;
          script = ''
            set -eu
            ${
              if mint then
                "token=$(${bin} token add --etcd ${lib.escapeShellArg (lib.concatStringsSep "," lh.etcd)} --roles ${lib.escapeShellArg (lib.concatStringsSep "," e.roles)})"
              else
                "token=$(cat ${lib.escapeShellArg e.tokenFile})"
            }
            # In the environment, not argv (visible in ps).
            export ORBITAE_JOIN_TOKEN="$token"
            exec ${bin} enroll \
              --lighthouse ${lib.escapeShellArg e.lighthouse} \
              --name ${lib.escapeShellArg e.name} \
              --roles ${lib.escapeShellArg (lib.concatStringsSep "," e.roles)} \
              --state-dir ${stateDir} \
              ${lib.optionalString (
                e.lighthouseCa != null
              ) "--lighthouse-ca ${lib.escapeShellArg e.lighthouseCa}"}

          '';
        };
      }
    ))

    (mkIf cfg.agent.enable (
      let
        a = cfg.agent;
        args = [
          "agent"
          "--state-dir"
          stateDir
          "--interface"
          a.interface
          "--listen-port"
          (toString a.listenPort)
          "--mesh"
          cfg.pool
          "--mtu"
          (toString a.mtu)
          "--lighthouse"
          (lib.concatStringsSep "," a.lighthouses)
        ]
        ++ optionals (a.advertise != [ ]) [
          "--advertise"
          (lib.concatStringsSep "," a.advertise)
        ]
        ++ optionals (a.lighthouseCa != null) [
          "--lighthouse-ca"
          a.lighthouseCa
        ]
        ++ optionals (a.relayAllow != [ ]) [
          "--relay-allow"
          (lib.concatStringsSep "," a.relayAllow)
        ]
        ++ optionals (a.metricsListen != null) [
          "--metrics-listen"
          a.metricsListen
        ]
        ++ a.extraArgs;
      in
      {
        boot.kernelModules = [ "wireguard" ];
        # wg and nft for operators (the relay table: `nft list table inet orbitae_relay`).
        environment.systemPackages = [
          pkgs.wireguard-tools
          pkgs.nftables
        ];
        systemd.services.orbitae-agent = {
          description = "orbitae mesh agent";
          wantedBy = [ "multi-user.target" ];
          after = [
            "network-online.target"
            "orbitae-enroll.service"
          ];
          wants = [ "network-online.target" ];
          # nft for the relay table; ip to check an existing wg0 on restart.
          path = [
            pkgs.nftables
            pkgs.iproute2
          ];
          environment.RUST_LOG = "info";
          serviceConfig = {
            # Wait for enrolment's certificate. (Not a .path unit: during a
            # switch it would restart the agent from the old unit definition
            # the moment the switch stops it.)
            ExecStartPre = "${pkgs.bash}/bin/bash -c 'until test -e ${stateDir}/node.pem; do sleep 5; done'";
            TimeoutStartSec = "infinity";
            ExecStart = "${bin} ${escapeShellArgs args}";
            Restart = "always";
            RestartSec = 5;
            # Relay hubs run nft and turn on forwarding: root, kept simple.
            NoNewPrivileges = true;
            ProtectHome = true;
            PrivateTmp = true;
          };
        };
        networking.firewall.allowedUDPPorts = mkIf a.openFirewall [ a.listenPort ];
        # The kernel firewall must not drop relayed wg0 -> wg0 traffic.
        networking.firewall.trustedInterfaces = [ a.interface ];
        # Agent-managed interface: keep networkd's hands off it.
        systemd.network.config.networkConfig.ManageForeignRoutes = false;
      }
    ))
  ];
}
