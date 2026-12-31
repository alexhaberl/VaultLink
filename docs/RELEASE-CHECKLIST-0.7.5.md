# v0.7.5 native-package release checklist

The [release state](../release/release-state.json) tracks development and
support separately. The planned publication date is **2027-01-01 UTC**.
See the [source review](../release/preparation-0.7.5.md) and
[qualification ledger](../release/qualification-0.7.5.json).

## Prepare and freeze

- [x] Review changes since 0.7.4, security assumptions, dependencies and the
  [retirement of the dedicated soak](SOAK-RUNNER.md).
- [x] Verify all nine refreshed builder inventories, OCI platforms, revision
  labels, base images, retained guest and QEMU locks, and the signing image.
- [x] Verify upgrade and rollback using the published 0.7.4 Debian package,
  the same configuration, SQLite database, keyring and passkeys.
- [ ] Merge the reviewed candidate and freeze the exact main commit until
  the public OCI index and both anonymous pull tests have been verified.

## Qualify one commit

- [ ] Pass native CI, NixOS and Docker on both architectures, both full
  900-second fuzz campaigns and all nine packages. Require p95 below two
  seconds for the native 50/20/5 workload.
- [ ] Bind reproducibility and all nine 100/40/10 QEMU guests to that same
  package run. Verify transfers, hashes, RSS, process identity and integrity.
  Repeat passkey upgrade and rollback with the frozen package.
- [ ] Verify dry run, candidate preflight and evidence preflight in order.
  Match unsigned assets, inspect the fresh lockfile audit and verify the
  latest status, workflow, event, branch, commit and conclusion for each gate.

## Publish and verify

- [ ] Verify the frozen main tip and UTC date, then sign the annotated tag.
  Compare the tag build with both preflights. Verify the 21 draft assets,
  ten signatures, checksums and fresh publication audit.
- [ ] Verify the immutable release, public downloads, GHCR index, both
  child digests and anonymous pulls. Record the publication receipt and
  update support, installation and recovery guidance.
