# orbitae: one binary (CA tooling, lighthouse, enroll/renew, agent).
{
  lib,
  rustPlatform,
  protobuf,
  # etcd allocation store for lighthouses (`--store etcd`); needs protoc.
  withEtcd ? true,
}:

let
  # Only what the build needs: editing scripts/ or the README doesn't rebuild.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
    ];
  };
  workspace = (lib.importTOML ../Cargo.toml).workspace.package;
in
rustPlatform.buildRustPackage {
  pname = "orbitae";
  inherit (workspace) version;
  inherit src;
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = lib.optionals withEtcd [ protobuf ];
  env = lib.optionalAttrs withEtcd { PROTOC = lib.getExe' protobuf "protoc"; };

  cargoBuildFlags = [
    "-p"
    "orbitae"
  ];
  buildFeatures = lib.optionals withEtcd [ "etcd" ];

  # Whole workspace. Tests needing root/a kernel interface (ORBITAE_KERNEL_TEST)
  # or a live etcd (ORBITAE_ETCD) skip themselves in the sandbox.
  cargoTestFlags = [ "--workspace" ];

  meta = {
    description = "Certificate-based WireGuard mesh agent (lighthouses, NAT traversal, relay)";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "orbitae";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
