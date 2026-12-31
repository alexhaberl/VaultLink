# 0.7.5 pre-freeze review

This review covers the changes since the [0.7.4 release](publication-0.7.4.json).
The [checklist](../docs/RELEASE-CHECKLIST-0.7.5.md) separates preparation
from the hosted tests on the final main commit.

## Build inputs

The package builder now installs cargo-audit and cargo-cyclonedx from
checksum-verified crates with reviewed dependency locks. All nine targets
require new builder images. The Dockerfile frontend, BuildKit, Rust 1.100.1,
guest recipes and QEMU harness inputs remain unchanged. The Debian runtime
image uses a separate updated base.

The Nix upgrade fixture pins the published 0.7.4 commit. The GitHub archive
hash was computed after reproducing the previous 0.7.3 NAR hash.

## Security and compatibility

The [audit changes](https://github.com/alexhaberl/VaultLink/pull/365) share
one shutdown deadline across both proxy listeners. A listener error or
timeout still stops the pair. CIFS setup no longer stops an existing mount
when exclusive file creation fails. The supported WebAuthn algorithms,
stored credential format and database schema are unchanged.

The local Linux/amd64 tests included an interrupted Unix proxy request,
a 16 MiB mTLS download during SIGTERM, successful and failed certificate
rotation, update recovery and CIFS rollback. The test certificate profiles
worked with both OpenSSL 3.5 and 4.1. Workspace and tool lockfiles passed
the preliminary RustSec checks with an empty advisory ignore list.
Evidence preflight and publication each require a fresh audit.
