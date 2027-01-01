# NixOS 26.05 release checklist

Apply this checklist to the next VaultLink release that claims NixOS support.
It does not amend the immutable 0.7.1 release or its eleven-gate history.

1. Freeze `flake.lock`, the Rust toolchain, package derivation, module,
   documentation and local/SMB VM tests before selecting the final commit.
   Pin one reviewed Nixpkgs 26.05 revision. Update the upgrade fixture's
   source pin to the actual immediately preceding supported VaultLink release
   before the candidate freeze. Check current NixOS support dates.
2. Build the package independently on three native GitHub runners per
   architecture (amd64 and arm64). Each worker boots one fresh guest for
   local storage, SMB or old-version upgrade and recovery. Require matching
   binary and full Nix output hashes across all three builds of each
   architecture. Check all six results against the commit and review evidence for
   mount identity, access control, readiness, transfer integrity, SQLite,
   restart and recovery behavior.
3. Require `vaultlink/nixos-amd64` and `vaultlink/nixos-arm64` from successful
   `.github/workflows/nixos.yml` runs for the exact candidate commit. Confirm
   workflow path, event, branch, conclusion, commit and artifact hashes. AMD64
   requires KVM; ARM64 uses QEMU TCG on the standard `ubuntu-24.04-arm` runner
   without a KVM feature requirement. Review the recorded accelerator and
   require every local-storage, SMB and upgrade/recovery guest to pass. Missing
   runner storage, an unavailable accelerator or one failed guest blocks the
   gate. Do not attach a persistent private self-hosted runner to public pull
   requests.
4. Preserve the existing nine native packages and exactly 21 release assets.
   Run native, package, fuzz, reproducibility and distro VM gates in their
   existing dependency order. Include both NixOS and both Docker gates in
   dry-run, candidate/evidence preflights and tag checks.
5. Sign only the reviewed, frozen commit. Check the published tag's signature
   and immutability, then document how users pin the tag and their host lock.
   Record both NixOS gate URLs in the new release-state entry. Keep earlier
   release entries and receipts unchanged.
