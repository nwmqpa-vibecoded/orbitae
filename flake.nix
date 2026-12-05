{
  description = "orbitae: certificate-based WireGuard mesh agent";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      # Hetzner: x86_64 (CX/CPX/CCX) and aarch64 (CAX). Darwin for development.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        orbitae = pkgs.callPackage ./nix/package.nix { };
        default = orbitae;
      });

      overlays.default = final: _prev: {
        orbitae = final.callPackage ./nix/package.nix { };
      };

      # `nix flake check`: builds the package, which runs the workspace tests.
      checks = forAllSystems (pkgs: {
        orbitae = self.packages.${pkgs.stdenv.hostPlatform.system}.orbitae;
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
