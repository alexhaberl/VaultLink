{
  description = "VaultLink for NixOS 26.05";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    previous = {
      url = "github:alexhaberl/VaultLink/b854c5b65be78880ef90a907cd5be072bb49becf";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, rust-overlay, previous }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      # The candidate and the 0.7.3 upgrade fixture pin the same Git revisions.
      cargoLockOutputHashes = {
        "rustls-acme-0.15.4" = "sha256-HZYCo1QyQK8KM1B/+gywJRV8hD0JQXJM9ttZOkHDMew=";
        "webauthn_rp-0.4.0+spec-3" = "sha256-ByBKhWFbCS0FjZuPNnkz/M2CNgpgVEoSQroGWYEjA/A=";
      };
      forSystems = f: nixpkgs.lib.genAttrs systems
        (system: f system (import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        }));
    in {
      packages = forSystems (system: pkgs:
        let
          vaultlink = pkgs.callPackage ./nix/package.nix {
            inherit cargoLockOutputHashes;
          };
        in { inherit vaultlink; default = vaultlink; });

      nixosModules.default = import ./nix/module.nix { inherit self; };

      checks = forSystems (system: pkgs:
        let
          vaultlink = self.packages.${system}.vaultlink;
          oldPackage = pkgs.callPackage ./nix/package.nix {
            inherit cargoLockOutputHashes;
            source = previous;
            packageVersion = "0.7.3";
            cargoLockFile = "${previous}/Cargo.lock";
          };
          mkTest = name: import (./nix/tests + "/${name}.nix") {
            inherit pkgs self system;
          };
        in {
          package = vaultlink;
          inherit oldPackage;
          local = mkTest "local";
          smb = mkTest "smb";
          upgrade = import ./nix/tests/upgrade.nix {
            inherit pkgs self system oldPackage;
          };
        });
    };
}
