{
  description = "orbitae: certificate-based WireGuard mesh agent";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    {
      self,
      nixpkgs,
    }:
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
      packages = forAllSystems (
        pkgs:
        rec {
          orbitae = pkgs.callPackage ./nix/package.nix { };
          default = orbitae;
        }
        # The release binary (no compile); Linux only.
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          orbitae-bin = pkgs.callPackage ./nix/package-bin.nix { };
        }
      );

      overlays.default = final: _prev: {
        orbitae = final.callPackage ./nix/package.nix { };
      };

      nixosModules.default = {
        imports = [
          ./nix/module.nix
          ./nix/kubernetes.nix
        ];
        nixpkgs.overlays = [ self.overlays.default ];
      };
      # The mesh alone (services.orbitae), for fleets that bring their own
      # Kubernetes module.
      nixosModules.mesh = {
        imports = [ ./nix/module.nix ];
        nixpkgs.overlays = [ self.overlays.default ];
      };

      # `nix flake check`: builds the package, which runs the workspace tests.
      checks = forAllSystems (pkgs: {
        orbitae = self.packages.${pkgs.stdenv.hostPlatform.system}.orbitae;
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
