# v0.7.3 native-package release checklist

[Release state](../release/release-state.json) is authoritative. The
[preparation review](../release/preparation-0.7.3.md) and [qualification
ledger](../release/qualification-0.7.3.json) describe the source review.
Only the final workflow receipts prove qualification.

## Prepare and freeze

- [x] Review changes from v0.7.2, [security assumptions](../THREAT_MODEL.md),
  dependency audit, image locks and the [soak retirement](SOAK-RUNNER.md).
- [x] Verify upgrade and rollback with 0.7.2 configuration, SQLite and passkeys.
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

[PR #339](https://github.com/alexhaberl/VaultLink/pull/339) froze [`b854c5b65be7`](https://github.com/alexhaberl/VaultLink/commit/b854c5b65be78880ef90a907cd5be072bb49becf).
The [signed tag](https://github.com/alexhaberl/VaultLink/tree/v0.7.3) resolves to that commit.
The [immutable release](https://github.com/alexhaberl/VaultLink/releases/tag/v0.7.3) was published at
`2026-12-13T21:03:48Z`. See the [publication receipt](../release/publication-0.7.3.json)
for both audits, the 21 asset hashes and the public container proof.

| Stage | Successful workflows |
| --- | --- |
| Native builds and testing | [Native CI](https://github.com/alexhaberl/VaultLink/actions/runs/49152984318), [NixOS](https://github.com/alexhaberl/VaultLink/actions/runs/49152984181), [Docker](https://github.com/alexhaberl/VaultLink/actions/runs/49152984336), [Packages](https://github.com/alexhaberl/VaultLink/actions/runs/49152984223), [Fuzz](https://github.com/alexhaberl/VaultLink/actions/runs/49153030318) |
| Same nine packages | [Reproducibility](https://github.com/alexhaberl/VaultLink/actions/runs/49154554139), [Distro VMs](https://github.com/alexhaberl/VaultLink/actions/runs/49154551010) |
| Preflights | [Dry run](https://github.com/alexhaberl/VaultLink/actions/runs/49160839827), [Candidate](https://github.com/alexhaberl/VaultLink/actions/runs/49162009081), [Evidence](https://github.com/alexhaberl/VaultLink/actions/runs/49162359896) |
| Publication | [Signed release](https://github.com/alexhaberl/VaultLink/actions/runs/49163140222), [GHCR and public pulls](https://github.com/alexhaberl/VaultLink/actions/runs/49163572525) |

The signed Debian 13 amd64 package from 0.7.2 and the 0.7.3 package from
the frozen run used the same configuration, keyring and SQLite database.
Three existing passkeys authenticated after upgrade. A fourth, created
with 0.7.3, also worked after rollback. SQLite integrity passed throughout.
The Debian 13 amd64 binary SHA-256 was
`fdbb1869759fc060cbb2f4bc54a86b83589f422be69a13475872d81f832d0df0`.

The dry run and both preflights produced identical unsigned files. All
ten Minisign signatures, nine package payloads, the SBOM bundle and checksums
were verified again after public download. The [soak retirement](SOAK-RUNNER.md)
applies. No multi-day or strict full-load latency result is claimed.
