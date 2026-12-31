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

[Refresh 53042275272](https://github.com/alexhaberl/VaultLink/actions/runs/53042275272)
built all nine targets from `0892457a966feafc095435a4550106182b138bcc`.
[PR #369](https://github.com/alexhaberl/VaultLink/pull/369) pins the generated
manifest without edits. Its SHA-256 is
`0a9c754817f0cfe10b31113c7aee7a62002f35d227a958905e8b1e0ec4b3c7f0`.
The runtime Dockerfile and signing image use the Debian 13 index from
that manifest.

The review matched all ten artifacts, nine platform digests, revision and
target labels, base images, snapshot date and complete package lists.
Compared with [refresh 51692988534](https://github.com/alexhaberl/VaultLink/actions/runs/51692988534),
34 of 3,255 package entries changed version. Each target retained the
same set of package names.

| Target | amd64 packages | arm64 packages | Updates on each architecture |
| --- | ---: | ---: | --- |
| Debian 13 | 372 | 371 | Linux headers |
| Ubuntu 24.04 | 370 | 369 | curl, libcurl, libcryptsetup and SQLite |
| Ubuntu 26.04 | 382 | 381 | SQLite |
| Fedora 44 | 383 | 384 | Enchant, Git, patch and RPM macros |
| Arch Linux | 243 | n/a | None |

The nine guest image references and all four QEMU lockfiles match the
previously reviewed pins. The QEMU runtime tests still run on the frozen
candidate with its own packages.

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

The merged [Cargo updates](https://github.com/alexhaberl/VaultLink/pull/366),
[smallvec](https://github.com/alexhaberl/VaultLink/pull/367) and
[cc](https://github.com/alexhaberl/VaultLink/pull/368) were tested together.
The [Nix action update](https://github.com/alexhaberl/VaultLink/actions/runs/49662126692)
failed to restore the Nix store. The pinned overlay did not provide the
[proposed Rust toolchain](https://github.com/alexhaberl/VaultLink/actions/runs/51686396669).
Both updates remain outside this release.

The preliminary Docker build used the candidate Cargo.lock with SHA-256
`3c9f950e3528ee87eb48ddcfd53962703ca048a214cd03e42b0d80ec8d4cb741`.
The local suite passed 884 Rust tests with two ignored. The API smoke test
passed. The signed 0.7.4 Debian 13 amd64 package and the local 0.7.5 build
shared a configuration, keyring and SQLite database. Three passkeys survived
the upgrade. All four worked after rollback, including one created on
0.7.5. SQLite integrity passed at every stage. Repeat this test with the
frozen package before publication.
