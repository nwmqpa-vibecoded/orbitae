# orbitae from the release binaries (.github/workflows/release.yml): no
# compile, the ELF is patched to this nixpkgs's glibc. Hashes: nix/release.json
# (scripts/update-release.sh).
{
  lib,
  stdenv,
  fetchurl,
  autoPatchelfHook,
}:

let
  release = lib.importJSON ./release.json;
  system = stdenv.hostPlatform.system;
in
stdenv.mkDerivation {
  pname = "orbitae";
  inherit (release) version;

  src = fetchurl {
    url = "https://github.com/nwmqpa-vibecoded/orbitae/releases/download/v${release.version}/orbitae-${system}";
    hash = release.hashes.${system};
  };
  dontUnpack = true;

  nativeBuildInputs = [ autoPatchelfHook ];
  # libgcc_s; libc and libm come with the stdenv.
  buildInputs = [ stdenv.cc.cc.lib ];

  installPhase = "install -Dm755 $src $out/bin/orbitae";

  meta = {
    description = "Certificate-based WireGuard mesh agent (prebuilt release binary)";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "orbitae";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
