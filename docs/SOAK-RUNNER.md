# Historical 72-hour qualification

On 2026-12-13 the maintainer retired the dedicated Debian staging test
for all versions starting with **0.7.3**. The three-day freeze delayed
dependency fixes whenever a new advisory required another candidate.
The decision applies to patch, minor and major releases. No host, SSH
credential, collector, replacement timer or synthetic success is required.

This accepts two gaps in release coverage. Slow memory growth and restarts
over several days may escape detection. Full-load p95 is diagnostic.
The [hosted gates](GITHUB-HOSTED-RUNNERS.md) still require native 50/20/5
smoke p95 below two seconds and all nine 100/40/10 QEMU workloads with
transfer, readback, hash, process, memory and SQLite integrity checks.
Fresh audits run during evidence preflight and immediately before publication.

## Historical evidence

Preserve prior archives, receipts and the recorded `vaultlink/72h-soak`
status. Use the signed source for the matching release to inspect the
original checks and raw evidence. The [0.7.2 protocol](https://github.com/alexhaberl/VaultLink/blob/v0.7.2/docs/SOAK-RUNNER.md)
describes the last mandatory run. Its [publication receipt](../release/publication-0.7.2.json)
and [completed checklist](RELEASE-CHECKLIST-0.7.2.md) remain unchanged.
