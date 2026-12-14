# 0.7.4 pre-freeze review

Reviewed on 2026-12-14 UTC against `a5360d7c7232d5cd87bd54ebb9374bd19c309f42`.
The [checklist](../docs/RELEASE-CHECKLIST-0.7.4.md) separates these local
checks from the required workflows on the frozen commit.

## CI-001 — Build inputs

The [previous review](preparation-0.7.3.md) records the verified inventories
from [builder run 49133835383](https://github.com/alexhaberl/VaultLink/actions/runs/49133835383)
and [pin PR 338](https://github.com/alexhaberl/VaultLink/pull/338).
The committed manifest still has SHA-256
`d9699d5ea6d7d5b2ac41e0db65de2571d9aca312986e2f87a0b6e851d01fabc9`.
The signing variable and runtime builder match its Debian 13 index
`sha256:d351dc9f2bcdf543ef97374a5e0f40a7e8a7679ad987dc7c01cd5f9e4424b282`.
Rust 1.100.1, the Dockerfile frontend, BuildKit, base images, builder and
guest recipes, guest pins and all four QEMU locks are unchanged.
The application lockfile changes do not require new build images.

The Nix upgrade fixture pins the published 0.7.3 commit. Its NAR hash was
computed from the GitHub archive after reproducing the 0.7.2 fixture hash.
Keep Determinate Nix 3.24.5. Both architectures failed to restore the
store on [PR 342](https://github.com/alexhaberl/VaultLink/pull/342) due
to the [cache schema incompatibility](https://github.com/nix-community/cache-nix-action/issues/372).

## SEC-001 — Source and dependencies

The [threat review](../THREAT_MODEL.md) covers the narrowly scoped PDF
framing change and the explicit Rustls provider. The seven patch updates
from [PR 343](https://github.com/alexhaberl/VaultLink/pull/343) retain the
existing ACME and WebAuthn source pins. The preliminary cargo-audit 0.22.2
check with `--deny warnings` and an empty ignore list passed using RustSec
`65a1036c9f9dd0462391d097dc7c0933d33e7e65`. The lockfile SHA-256 was
`80c9b8f7473909bdb69953c253117255133f0cd7cbaddfd2f40563c7fc446042`.
Evidence preflight and publication each require a fresh audit.

## Upgrade and rollback

The local Debian check matched the 0.7.3 amd64 package, its signature file
and its extracted binary against the [immutable receipt](publication-0.7.3.json).
The [upgrade test](../deploy/docker/webauthn-upgrade-smoke.py) reused the
same configuration, keyring and SQLite database across 0.7.3, a local
0.7.4 release build and rollback to 0.7.3. All three original passkeys
authenticated after upgrade. A fourth registered with 0.7.4 also worked
after rollback. Counter updates and SQLite integrity passed at every stage.
Repeat the test with the Debian binary from the frozen package run.
