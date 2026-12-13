# 0.7.3 pre-freeze review

Reviewed on 2026-12-13 UTC against `e81fbd86b26d365a19bb7fb6d6ec06da19956cac`
and the 0.7.3 version and policy changes. This record covers preparation.
The final run IDs, binary hashes and publication receipts belong to the
frozen commit.

## CI-001 — Immutable build inputs

The [builder refresh](https://github.com/alexhaberl/VaultLink/actions/runs/49133835383)
succeeded by manual dispatch on `main` at `28f8a2736415c396b3988a75988479354bb4ddfc`.
[PR 338](https://github.com/alexhaberl/VaultLink/pull/338) changed only the
generated target manifest and runtime builder reference. The downloaded
artifact matched its GitHub SHA-256. Its manifest matched the committed
bytes with SHA-256 `d9699d5ea6d7d5b2ac41e0db65de2571d9aca312986e2f87a0b6e851d01fabc9`.
The nine package inventories were sorted, unique and matched their pinned
hashes. Counts for amd64/arm64 were Debian 372/371, Ubuntu 24.04 370/369,
Ubuntu 26.04 382/381, Fedora 384/385 and Arch amd64 243.

The Debian signing variable and runtime builder match the manifest index
`sha256:d351dc9f2bcdf543ef97374a5e0f40a7e8a7679ad987dc7c01cd5f9e4424b282`.
The Rust 1.100.1 refresh did not change the pinned Dockerfile frontend,
BuildKit, QEMU or guest recipes, guest pins or four QEMU lock files.
The Nix upgrade fixture pins the published 0.7.2 source for both architectures.

## SEC-001 — Source and dependencies

The preliminary `cargo audit` 0.22.2 run used a newly fetched RustSec
database at `9af89d8dc6de67777f9d58b78106c8add835ea2b`,
`--deny warnings` and no ignored advisories. The candidate lockfile
SHA-256 was `57712e9b756f0423884006c909aa91a48197ebc46dd5e82e878b8fc5254b31b4`.
It passed with no findings. Evidence preflight and publication each require
a new audit of the committed lockfile.

The [threat review](../THREAT_MODEL.md) covers the standalone TLS acceptor,
ACME, browser passkeys and SQLite compatibility. The [soak decision](../docs/SOAK-RUNNER.md)
records the accepted gaps in time-based measurements. The native and guest
load checks remain mandatory. No comparative performance or 72-hour result
is claimed.

## Compatibility check

The local isolated Linux test verified the published 0.7.2 Debian amd64
package and signature file against the immutable receipt and the extracted
binary against its recorded SHA-256. With the same configuration, keyring
and database, all three original credentials (ES256, ES384 and Ed25519)
authenticated on 0.7.2 and a Rust 1.100.1 release build of 0.7.3. A fourth
credential registered on 0.7.3 also authenticated after rollback to 0.7.2.
Counter updates and SQLite integrity passed at every stage. This preliminary
check is separate from the final package, NixOS and VM gates.
