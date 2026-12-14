# v0.7.4 native-package release checklist

[Release state](../release/release-state.json) is authoritative. The
[preparation review](../release/preparation-0.7.4.md) and [qualification
ledger](../release/qualification-0.7.4.json) describe the source review.
Only the final workflow receipts prove qualification.

## Prepare and freeze

- [x] Review changes from v0.7.3, [security assumptions](../THREAT_MODEL.md),
  dependency audit, image locks and the [soak retirement](SOAK-RUNNER.md).
- [x] Verify upgrade and rollback with 0.7.3 configuration, SQLite and passkeys.
- [x] Review and merge the version, policy and release notes. Recheck all
  pins, including the Debian signing image. Freeze the exact main commit
  through GHCR verification. Changing the candidate requires fresh gates.

## Qualify one commit

- [x] Pass native CI, NixOS and Docker on both architectures, all nine
  packages with strict 50/20/5 latency and both 900-second fuzz campaigns.
- [x] Bind reproducibility and all nine 100/40/10 QEMU guests to the same
  successful package run. Require RSS, hash, transfer and integrity checks.
- [x] Verify the dry run and candidate preflight. Pass evidence preflight
  with a fresh audit and matching unsigned asset checksums. Verify the
  latest status, run conclusion, producer, event, commit and branch per gate.

## Publish and verify

- [x] On the committed UTC date, sign the annotated tag for the frozen tip.
  Verify both preflight sets, the extracted binary, the signed draft's 21
  assets, the fresh publication audit and immutable public release.
- [x] Verify publication of the GHCR index, both child digests and the
  anonymous amd64/arm64 pull and runtime tests. Record the publication
  receipt and update installation, recovery and supported-version guidance.

## Verification record

[PR #344](https://github.com/alexhaberl/VaultLink/pull/344) froze
[`1a70f6fcacc3`](https://github.com/alexhaberl/VaultLink/commit/1a70f6fcacc314dc12f6f066281c826260fbfa79).
The [signed tag](https://github.com/alexhaberl/VaultLink/tree/v0.7.4)
resolves to that commit. The [immutable release](https://github.com/alexhaberl/VaultLink/releases/tag/v0.7.4)
was published at `2026-12-14T21:17:28Z`. The [publication receipt](../release/publication-0.7.4.json)
records both fresh audits, all 21 asset hashes and the public container proof.

| Stage | Successful workflows |
| --- | --- |
| Native builds and testing | [Native CI](https://github.com/alexhaberl/VaultLink/actions/runs/49371697523), [NixOS](https://github.com/alexhaberl/VaultLink/actions/runs/49371697305), [Docker](https://github.com/alexhaberl/VaultLink/actions/runs/49371697520), [Packages](https://github.com/alexhaberl/VaultLink/actions/runs/49371697475), [Fuzz](https://github.com/alexhaberl/VaultLink/actions/runs/49371761541) |
| Same nine packages | [Reproducibility](https://github.com/alexhaberl/VaultLink/actions/runs/49376173140), [Distro VMs](https://github.com/alexhaberl/VaultLink/actions/runs/49376166327) |
| Preflights | [Dry run](https://github.com/alexhaberl/VaultLink/actions/runs/49386252299), [Candidate](https://github.com/alexhaberl/VaultLink/actions/runs/49392340071), [Evidence](https://github.com/alexhaberl/VaultLink/actions/runs/49393075939) |
| Publication | [Signed release](https://github.com/alexhaberl/VaultLink/actions/runs/49394196584), [GHCR and public pulls](https://github.com/alexhaberl/VaultLink/actions/runs/49395086976) |

The nine native 50/20/5 runs had a worst metadata p95 of 0.341824 seconds
and range time to first byte p95 of 0.535037 seconds. All nine QEMU guests
passed the 100/40/10 functional checks with diagnostic latency.
The [soak retirement](SOAK-RUNNER.md) applies.

The verified 0.7.3 Debian 13 amd64 package and the frozen 0.7.4 package
shared a test configuration, keyring and SQLite database. Three existing
passkeys authenticated after upgrade. A fourth, created on 0.7.4, also
authenticated after rollback. SQLite integrity passed throughout.
The 0.7.4 binary SHA-256 was
`b904a2f90581e5f718c4996973721457f8eb8561e95d5fb487d75d3724e381ca`.

The dry run, both preflights and tag build produced identical unsigned
files. All ten Minisign signatures, nine package payloads, the SBOM bundle
and checksums were verified again after public download.
