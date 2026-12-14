# v0.7.4 native-package release checklist

[Release state](../release/release-state.json) is authoritative. The
[preparation review](../release/preparation-0.7.4.md) and [qualification
ledger](../release/qualification-0.7.4.json) describe the source review.
Only the final workflow receipts prove qualification.

## Prepare and freeze

- [x] Review changes from v0.7.3, [security assumptions](../THREAT_MODEL.md),
  dependency audit, image locks and the [soak retirement](SOAK-RUNNER.md).
- [x] Verify upgrade and rollback with 0.7.3 configuration, SQLite and passkeys.
- [ ] Review and merge the version, policy and release notes. Recheck all
  pins, including the Debian signing image. Freeze the exact main commit
  through GHCR verification. Changing the candidate requires fresh gates.

## Qualify one commit

- [ ] Pass native CI, NixOS and Docker on both architectures, all nine
  packages with strict 50/20/5 latency and both 900-second fuzz campaigns.
- [ ] Bind reproducibility and all nine 100/40/10 QEMU guests to the same
  successful package run. Require RSS, hash, transfer and integrity checks.
- [ ] Verify the dry run and candidate preflight. Pass evidence preflight
  with a fresh audit and matching unsigned asset checksums. Verify the
  latest status, run conclusion, producer, event, commit and branch per gate.

## Publish and verify

- [ ] On the committed UTC date, sign the annotated tag for the frozen tip.
  Verify both preflight sets, the extracted binary, the signed draft's 21
  assets, the fresh publication audit and immutable public release.
- [ ] Verify publication of the GHCR index, both child digests and the
  anonymous amd64/arm64 pull and runtime tests. Record the publication
  receipt and update installation, recovery and supported-version guidance.
