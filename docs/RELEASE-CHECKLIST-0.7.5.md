# v0.7.5 native-package release checklist

The [release state](../release/release-state.json) tracks development and
support separately. The publication date was **2027-01-01 UTC**.
See the [source review](../release/preparation-0.7.5.md) and
[qualification ledger](../release/qualification-0.7.5.json).

## Prepare and freeze

- [x] Review changes since 0.7.4, security assumptions, dependencies and the
  [retirement of the dedicated soak](SOAK-RUNNER.md).
- [x] Verify all nine refreshed builder inventories, OCI platforms, revision
  labels, base images, retained guest and QEMU locks, and the signing image.
- [x] Verify upgrade and rollback using the published 0.7.4 Debian package,
  the same configuration, SQLite database, keyring and passkeys.
- [x] Merge the reviewed candidate and freeze the exact main commit until
  the public OCI index and both anonymous pull tests have been verified.

## Qualify one commit

- [x] Pass native CI, NixOS and Docker on both architectures, both full
  900-second fuzz campaigns and all nine packages. Require p95 below two
  seconds for the native 50/20/5 workload.
- [x] Bind reproducibility and all nine 100/40/10 QEMU guests to that same
  package run. Verify transfers, hashes, RSS, process identity and integrity.
  Repeat passkey upgrade and rollback with the frozen package.
- [x] Verify dry run, candidate preflight and evidence preflight in order.
  Match unsigned assets, inspect the fresh lockfile audit and verify the
  latest status, workflow, event, branch, commit and conclusion for each gate.

## Publish and verify

- [x] Verify the frozen main tip and UTC date, then sign the annotated tag.
  Compare the tag build with both preflights. Verify the 21 draft assets,
  ten signatures, checksums and fresh publication audit.
- [x] Verify the immutable release, public downloads, GHCR index, both
  child digests and anonymous pulls. Record the publication receipt and
  update support, installation and recovery guidance.

## Verification record

[PR #370](https://github.com/alexhaberl/VaultLink/pull/370) froze
[`89b5a2175f18`](https://github.com/alexhaberl/VaultLink/commit/89b5a2175f18466f1f70013a43315a61287f71f3).
The [signed tag](https://github.com/alexhaberl/VaultLink/tree/v0.7.5)
resolves to that commit. The [immutable release](https://github.com/alexhaberl/VaultLink/releases/tag/v0.7.5)
was published at `2027-01-01T00:20:22Z`. The [publication receipt](../release/publication-0.7.5.json)
records both fresh audits, all 21 asset hashes and the public container proof.

| Stage | Successful workflows |
| --- | --- |
| Native builds and testing | [Native CI](https://github.com/alexhaberl/VaultLink/actions/runs/53050049742), [NixOS](https://github.com/alexhaberl/VaultLink/actions/runs/53050049703), [Docker](https://github.com/alexhaberl/VaultLink/actions/runs/53050049763), [Packages](https://github.com/alexhaberl/VaultLink/actions/runs/53050049645), [Fuzz](https://github.com/alexhaberl/VaultLink/actions/runs/53050117145), [Security audit](https://github.com/alexhaberl/VaultLink/actions/runs/53050126000) |
| Same nine packages | [Reproducibility](https://github.com/alexhaberl/VaultLink/actions/runs/53051945068), [Distro VMs](https://github.com/alexhaberl/VaultLink/actions/runs/53051937246) |
| Preflights | [Dry run](https://github.com/alexhaberl/VaultLink/actions/runs/53058370257), [Candidate](https://github.com/alexhaberl/VaultLink/actions/runs/53059353892), [Evidence](https://github.com/alexhaberl/VaultLink/actions/runs/53059784580) |
| Publication | [Signed release](https://github.com/alexhaberl/VaultLink/actions/runs/53060347694), [GHCR and public pulls](https://github.com/alexhaberl/VaultLink/actions/runs/53061364824) |

The worst native p95 across nine 50/20/5 runs was 0.237029 seconds for
metadata and 0.367015 seconds for range time to first byte. All nine
QEMU guests passed the 100/40/10 functional workload. Latency was
diagnostic under TCG. The highest p95 values occurred on Ubuntu 24.04
arm64 (89.765 seconds for metadata and 152.270 seconds for range time to
first byte). The transfer hashes, process identity, memory limits and
integrity checks passed on every target.

The signed 0.7.4 and frozen 0.7.5 Debian 13 amd64 packages shared the
same configuration, keyring and SQLite database. Three passkeys survived
the upgrade. All four authenticated after rollback, including a passkey
created on 0.7.5. SQLite integrity passed throughout. The 0.7.5 binary
SHA-256 was `c85930ab267db0a5b13eaa0e7836bdb5ce3cdb2e3cad70ccf22e54fc75dc1c54`.

The dry run, candidate, evidence and tag builds produced identical
unsigned files. The first tag attempt assembled the packages and recorded
the effective qualification. The publication job stopped at the policy
check before signing. Its successful retry used the same unsigned files
and ran a fresh audit immediately before publication.

Independent checks of all public downloads verified
the ten Minisign signatures, nine payloads, SBOM bundle and checksums.
