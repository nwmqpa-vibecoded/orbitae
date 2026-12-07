# orbitae

A WireGuard mesh agent for a multi-site Kubernetes cluster spanning VPSes, bare metal, and homelabs behind NAT.
Node identity comes from certificates alone: there are no hardcoded IPs.

## Model

- **Identity.** Each node has an Ed25519 identity key and an X25519 WireGuard key.
  The CA issues an X.509 cert that binds:
  - the node name (CN, also `<name>.<mesh-domain>`),
  - the mesh IP (SAN iPAddress),
  - the WireGuard key and roles (custom extensions under a placeholder PEN; see TODO).
- **Allocation (lighthouses).** `POST /v1/enroll` is served behind a load balancer and works only when the store has quorum (etcd).
  - Idempotent per identity (`sha256(identity pubkey)`).
  - The one-time join token is consumed in the same transaction.
  - IPs are never reused.
  - In the minority it returns `503` with `Retry-After`.
- **Announcements.** Nodes sign "where I am" records. Lighthouses relay them without being trusted: the highest `seq` wins, records expire, and no consensus is needed.
- **Transport.** TLS on the lighthouse API is optional.
  - Either the lighthouse serves HTTPS itself (`--tls-cert`/`--tls-key`, reloaded on SIGHUP), or a gateway in front terminates TLS.
    With a gateway, pass `--trusted-proxy <cidr>` so `X-Forwarded-For` gives the real client IP.
  - Clients use the public web roots, or pin a CA with `--lighthouse-ca`. `enroll` saves the pinned CA for the agent and renewals.
  - The only secret is the join token, so `enroll` refuses plain `http://` to a remote host unless `--allow-http`.
    Everything else is public or signed end to end.
  - `orbitae tls self-signed` makes a dev CA and server certificate.
- **Renewal.** Certificates are short-lived (30 days by default) and stand in for revocation.
  Agents renew once a third of the lifetime remains (`POST /v1/renew`, or `orbitae renew` by hand), with no join token.
  The CSR proves the identity key, and the stored allocation decides the IP and roles.
  Deleting an allocation stops that node's renewals. An expired certificate needs a new enrolment.
- **Observations.** Lighthouses sign the endpoint their WireGuard sees for each node (its real NAT mapping); only `lighthouse`-role certs may.
- **Paths.** Each peer is punched first, then goes Direct (the kernel roams the endpoint) or Relayed (backoff, rotating candidate endpoints).
  The WireGuard planner never puts an identical prefix on two peers.
- **Relays.** Both ends of a relayed pair must use the same lighthouse: WireGuard drops a packet arriving from a peer whose allowed IPs don't hold its source.
  So each pair's relay is chosen by rendezvous hashing over the two node keys, among the lighthouses with a fresh handshake, and both ends compute the same answer.
  A sticky default relay carries the mesh-wide catch-all for nodes not known yet.
- **Restarts.** A restarted agent keeps `wg0` as it finds it when the key, port, MTU and address still match, so WireGuard sessions survive upgrades.
  It changes no peer until a lighthouse has answered.
  (Reconfiguring `wg0` would drop every peer, cutting a NAT'd node off until its own handshake retry, about 15 s.)

## Crates

| crate | what |
|---|---|
| `orbitae-core` | keys, CSR, CA issuing, cert verification, signed announcements, registry |
| `orbitae-alloc` | allocator + `AllocStore` (in-memory with fault injection; etcd behind `--features etcd`) |
| `orbitae-wg` | desired-state planner, fake backend, Linux kernel backend (netlink) |
| `orbitae-nat` | path state machine (punch → direct / relayed) |
| `orbitae` | CLI: `ca init`, `lighthouse`, `enroll`, `agent` |

## Develop

```bash
direnv allow        # or: devenv shell
devenv up           # local single-member etcd
check-all           # fmt + clippy + tests
cargo test -p orbitae-alloc --features etcd   # with ORBITAE_ETCD set (devenv sets it)
vm-test             # Kiri VM: kernel WireGuard + sites behind cone/symmetric NATs over HTTPS: direct, relayed, isolation, cert rollover, TLS reload
```

## Nix

```bash
nix build .#orbitae          # this machine (runs the workspace tests in the build)
nix flake check              # same, as a check
./scripts/vm-nix-build.sh    # aarch64-linux build inside the Kiri VM (no Linux builder here)
ORBITAE_BIN=/opt/nixhome/result-orbitae/bin/orbitae ./scripts/vm-test.sh   # e2e on the Nix build
```

- `packages.{x86_64-linux,aarch64-linux,aarch64-darwin}.orbitae`: Hetzner x86 (CX/CPX/CCX) and Arm (CAX), plus macOS for development.
  The etcd store is built in; set `withEtcd = false` to drop protoc.
- `overlays.default` adds `pkgs.orbitae`; `nixosModules.default` is `services.orbitae` (`nix/module.nix`): `lighthouse`, `enroll` (first boot, oneshot) and `agent`.
- The package source is only `Cargo.*` and `crates/`, so editing scripts or docs doesn't trigger a rebuild.

## Deploying

The fleet configuration (inventory, installer, secrets) lives outside this repository: it imports `nixosModules.mesh` and sets `services.orbitae.package` to the release binary, `packages.<system>.orbitae-bin` (see below).
A host needs a lighthouse endpoint and a one-time join token:

```bash
orbitae token add ... > token        # on a lighthouse, or POST /v1/tokens with the admin token
ORBITAE_JOIN_TOKEN=$(cat token) orbitae enroll --lighthouse https://<endpoint> \
  --name my-node --roles worker && rm token
sudo scripts/install-agent.sh https://<endpoint>
```

`install-agent.sh` installs the agent as an enabled systemd service (`orbitae agent --lighthouse ...` runs it in the foreground instead).
On NixOS: `services.orbitae.enroll.tokenFile` + `services.orbitae.agent`.

### Release binaries

`scripts/release.sh vX.Y.Z` (version already in `Cargo.toml`, committed on `main`) checks formatting, clippy and the tests, tags, and pushes the tag.
`.github/workflows/release.yml` then builds `orbitae` for x86_64 and aarch64 Linux, publishes a GitHub release with both binaries and their checksums, and commits their hashes to `nix/release.json` on `main`.
`packages.<system>.orbitae-bin` fetches the pinned binary and patches it for NixOS (`autoPatchelfHook`), so a host installs it without compiling the crate.
`scripts/update-release.sh` pins a release by hand if the workflow's commit didn't land.
CI (`.github/workflows/ci.yml`) runs format, clippy (warnings are errors) and the tests on every push and pull request.

## Kubernetes (kubeadm over the mesh)

The lighthouses are the kubeadm control plane (`services.orbitae.kubernetes`, `nix/kubernetes.nix`).
It follows the layout of `nebulis-proxmox/nixos`: NixOS owns the packages, CRI-O, the kubelet unit and the cluster CAs, and kubeadm owns `/etc/kubernetes`.

- **Shared CAs:** the cluster CAs (ca, front-proxy-ca, sa) are shared secrets.
  So any control plane can mint a one-hour admin kubeconfig, create its own bootstrap token and join, and every control plane runs the same idempotent units.
  The seed runs `kubeadm init` and applies flannel.
- **Mesh addresses:** node IPs are mesh IPs, the API endpoint is `k8s-api.orbitae.internal` (the seed's mesh IP for now), and flannel runs VXLAN with `--iface=wg0`.
- **External etcd:** the API stores its data in the lighthouses' etcd, over the underlay.
- **Subnets:** pods use `10.244.0.0/16`. Services use `10.112.0.0/16`, because kubeadm's default `10.96.0.0/12` contains the mesh.
- **Relay hubs:** the agents on control planes forward `wg0` ↔ the pod network (`--relay-allow 10.244.0.0/16`).
  A pod reaching another node's mesh IP, such as an API server behind the `kubernetes` service, goes through that path.
- **Non-NixOS workers:** `scripts/k8s-worker.sh` installs CRI-O and kubeadm from pkgs.k8s.io and joins.
  It is tested on the Kiri machine, a privileged container behind NAT, where it uses the `vfs` storage driver.
  What must survive a reboot is written as configuration: the kubelet waits for the agent's `wg0` and restores the API host entry before each start (Kiri, like Docker, regenerates `/etc/hosts`), plus a sysctl file and a tmpfiles link for the kubelet's DNS.
  Re-run it with no argument on a joined node to apply these.
  The Kiri worker comes back on its own after `kiri machine restart`.

```bash
scripts/k8s-test.sh 4   # nodes Ready on mesh IPs; pod->pod on every node pair; DNS; services; API via service; no relay drops
```

## Monitoring and restarts

`--metrics-listen ADDR` (module: `lighthouse.metricsListen`, `agent.metricsListen`) serves Prometheus metrics on `/metrics`, off by default and without authentication: keep it on the mesh.

| metric | alert when |
|---|---|
| `orbitae_agent_certificate_expiry_timestamp_seconds` | under a week away: renewal is failing |
| `orbitae_agent_lighthouse_up`, `orbitae_agent_last_sync_timestamp_seconds` | no lighthouse answers |
| `orbitae_agent_peer_handshake_age_seconds`, `orbitae_agent_peer_path` | a peer stops handshaking, or stays relayed |
| `orbitae_lighthouse_store_up` | allocations can't be committed |
| `orbitae_lighthouse_registry_nodes` | fewer nodes announce than you run |
| `orbitae_lighthouse_requests_total{path,code}` | refusals or rate limiting (429) climb |

The agent saves the last table the lighthouses served (`peers.json` in its state directory, records still signed). A node that reboots while no lighthouse answers rejoins the mesh from it; nothing in it outlives its certificate, and it is dropped once a lighthouse has been answering for half an announcement lifetime without it.

## Roadmap / TODO

1. ~~Signed records + cert issuance~~
2. ~~Allocator on etcd, idempotency, fault-injection tests~~ (turmoil simulation still pending)
3. ~~wg0 via netlink~~
4. ~~Hole punching + routed relay~~
   - Path state machine; announce/fetch through lighthouses (`/v1/announce`, `/v1/peers`, `--gossip` between lighthouses).
     Agents verify every record locally.
   - Lighthouse-role agents run as relays (hub mode).
     Every node is peered on its /32, and the kernel forwards `wg0`→`wg0`.
     An nftables table (`inet orbitae_relay`) confines forwarding to the mesh and is removed on stop.
   - Lighthouse agents sign and publish where their `wg0` sees each node (`/v1/observations`): the real NAT mapping, port included.
     Nodes punch those endpoints first, then HTTP source IP + `wg_port`, then advertised endpoints.
     A new top candidate that hasn't been tried is punched immediately, without waiting out the backoff.
     Cone NATs that rewrite ports go direct; symmetric NATs fall back to the relay.
5. Later: openraft store, UDP-forwarding relay.

Also open:
- CA rotation (nodes trust exactly one CA, pinned at enrolment); an allocation-delete (revoke) CLI
- several lighthouses: a node behind symmetric NAT is seen at a different port by each; the punch rotates through them, but only relaying works there
- relay next to other firewalls: a `drop` forward policy elsewhere (Docker, `FORWARD DROP`) still applies
- full chain verification (rustls-webpki)
- a real IANA PEN to replace `1.3.6.1.4.1.99999`
- sd-notify
- nixosTest for the module (needs a KVM-capable Linux builder)
- sops-nix (or similar) instead of pushing secrets by hand; an offline root over the mesh CA
- a minted lighthouse token is left in etcd if enrolment fails after minting it
- Kubernetes API endpoint: a node-local load balancer over every control plane (it is the seed's mesh IP today)
- Kubernetes workers on NixOS (`role = "worker"` with a join-token file); only control planes self-join
