{ pkgs, lib, config, ... }:
{
  # Rust toolchain from nixpkgs (rustc, cargo, clippy, rustfmt, rust-analyzer).
  languages.rust = {
    enable = true;
    components = [ "rustc" "cargo" "clippy" "rustfmt" "rust-analyzer" ];
  };

  packages = with pkgs; [
    protobuf        # etcd-client (feature `etcd`) generates gRPC code at build time
    etcd            # local allocation store for development
    cargo-nextest
    cargo-deny
    wireguard-tools # `wg` for inspecting interfaces
  ] ++ lib.optionals stdenv.isLinux [ iproute2 nftables ];

  env.PROTOC = "${pkgs.protobuf}/bin/protoc";
  env.ORBITAE_ETCD = "http://127.0.0.1:2379";

  # `devenv up` starts a single-member etcd for allocator development.
  processes.etcd.exec = ''
    exec etcd \
      --data-dir "${config.env.DEVENV_STATE}/etcd" \
      --listen-client-urls http://127.0.0.1:2379 \
      --advertise-client-urls http://127.0.0.1:2379 \
      --listen-peer-urls http://127.0.0.1:2380
  '';

  scripts = {
    check-all.exec = ''
      cargo fmt --all --check
      cargo clippy --workspace --all-targets -- -D warnings
      cargo test --workspace
    '';
    # Linux-only code (netlink, kernel WireGuard) builds and runs in a Kiri VM.
    vm-test.exec = ''
      exec ./scripts/vm-test.sh "$@"
    '';
  };

  # `devenv test` starts the processes above (etcd), then runs this.
  enterTest = ''
    cargo test --workspace
    wait_for_port 2379
    cargo test -p orbitae-alloc --features etcd --test etcd
  '';
}
