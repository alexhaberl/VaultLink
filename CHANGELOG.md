# Changelog

## 0.7.5 — 2027-01-01

### Shutdown and storage

- Let in-flight reverse proxy requests finish when VaultLink receives SIGTERM.
  The application and health listeners now share a 25-second deadline.
  Both Compose examples and the Kubernetes deployment allow 45 seconds for
  shutdown. Apply the updated manifests to use the longer grace period.
- Preserve existing mounts if CIFS setup cannot create its configuration
  files. Setup removes only the files it created before the failure.

### Dependencies and testing

- Refresh the Debian runtime image and Rust dependencies, including Tokio,
  UUID and rpassword. Pin and audit the dependency graphs of the build,
  coverage, fuzz and security tools separately from VaultLink.
- Test mTLS downloads during shutdown, TLS certificate replacement, update
  recovery and CIFS setup. Use explicit certificate identifiers in the
  OpenSSL test fixtures. Existing credentials and database formats are unchanged.

## 0.7.4 — 2026-12-14

### PDF previews

- Fix blank PDF previews in the file manager and public shares. The browser
  can now embed inline PDF responses from the same origin, including byte
  ranges. Pages, downloads, errors and other preview types still deny
  framing. No configuration change or database migration is required.

### Dependencies

- Update Rustls to 0.23.49 and select the existing AWS-LC provider explicitly
  for proxy mTLS validation and serving. Keep the pinned rustls-acme source.
- Update find-msvc-tools, keccak, mio, socket2, tracing-attributes and
  tracing-core to their reviewed patch releases.

## 0.7.3 — 2026-12-13

### Security and compatibility

- Update bundled SQLite via `rusqlite` 0.41.1 and `libsqlite3-sys` 0.39.1,
  Rustls to 0.23.48, rustls-webpki to 0.103.17, and the Serde stack to
  `serde` 1.0.230 and `serde_json` 1.0.157. Drop Askama's unused TOML
  configuration parser and replace yanked dependency versions.
- Upgrade the pinned WebAuthn implementation to 0.4.0+spec-3 with
  Curve25519-Dalek 5.1.0, RSA 0.10.0 and crypto-bigint 0.7.12. Remove the
  remaining audit exceptions for [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)
  and [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html).
  CI and release audits deny warnings with an empty ignore list.
- Prefer X25519MLKEM768 for compatible standalone TLS clients. Preserve
  conventional key exchange, certificate reloads, handshake deadlines and
  ACME TLS-ALPN-01 validation with the new axum-server integration.
- Accept browser WebAuthn responses and preserve existing passkeys and
  signature counters. Keep the v1 SQLite credential format readable by
  0.7.2 and restrict registration and stored keys to ES256, ES384 and Ed25519.
- Replace Chrono with `time` and pin the corresponding rustls-acme source.
  Preserve RFC 3339 API timestamps, SQLite text ordering and schema 12.
  Back up the database, keyring, configuration and files together before upgrading.

### Reliability and testing

- Recover share summaries after an interrupted cache refresh. Consolidate
  raw preview range headers and expand coverage for preview boundaries, ZIP
  directories, corrupt schemas, ACME startup and database errors.
- Improve cancellation and cleanup of concurrent metadata load clients.
  Add regression tests for passkey upgrades and rollback, request handling,
  package recovery and minimum module coverage.
- Tighten OCI manifest comparisons and bind publication to verified native
  binaries, artifact digests and the effective successful job attempts.
  Track architecture failures independently across retries. Exercise Docker
  Engine, rootless Docker and Kubernetes on both native architectures.
- Narrow Nix package inputs, reuse the Nix store and force fresh guest checks.
  Test upgrades from the signed 0.7.2 source and recovery on both architectures.

### Builds, documentation and release policy

- Move to Rust 1.100.1, refresh all nine native builders and Debian snapshot
  locks, and update Cargo, Nix overlay and GitHub Actions dependencies.
  Bound APT retries, improve runner shutdown diagnostics and align sanitizer
  settings for fuzz coverage.
- Refresh deployment, package verification, update and rollback guides.
  Preserve verification of historical collector runs even when a later
  successful collection changed the recorded status URL.
- Retire the dedicated [72-hour soak](docs/SOAK-RUNNER.md) from this release.
  All nine native package tests keep strict latency checks. The nine QEMU
  guests retain full workloads with diagnostic timing. Multi-day memory
  growth and strict full-load latency are no longer qualified.
- Check all unsigned release inputs against the preflights. Audit the frozen
  lockfile against fresh RustSec data during evidence preflight and again
  immediately before publication.

[All changes since v0.7.2](https://github.com/alexhaberl/VaultLink/compare/v0.7.2...v0.7.3)
· [Release checklist](docs/RELEASE-CHECKLIST-0.7.3.md)
· [Publication receipt](release/publication-0.7.3.json)

## 0.7.2 — 2026-10-05

[Published release](https://github.com/alexhaberl/VaultLink/releases/tag/v0.7.2),
qualified with all nine packages, distro VMs, native NixOS and Docker gates,
and the full 72-hour soak. See the [release checklist](docs/RELEASE-CHECKLIST-0.7.2.md)
and [publication evidence](release/publication-0.7.2.json).

- Support [NixOS 26.05 deployment](docs/NIXOS.md) through the signed-tag
  repository flake on x86_64 and aarch64, with exact-commit build and boot checks.
- Publish the first multiarch OCI runtime image for [Docker Engine](docs/DOCKER.md)
  and [rootless Docker](docs/DOCKER-ROOTLESS.md) on Linux amd64/arm64 after the
  signed native release. Both public architecture runtime suites passed.
- Support [Kubernetes 1.36 deployment](docs/KUBERNETES.md) using that image and
  a single pod with separate persistent state and storage volumes, qualified
  on both architectures.
- Bound per-share public upload directories and add owner-scoped operation IDs
  for safe upload retries before commit. An interrupted commit reports an
  explicit unknown outcome for manual inspection instead of resending the file.
  Schema 11 and 12 add directory counts and hash-only operation receipts.
- Authenticate reverse-proxy traffic through a private Unix peer-UID boundary
  or mutual TLS, and accept forwarding headers only from a verified proxy.
- Tighten transfer authorization, upload and setup recovery, and container
  startup checks.
- Continue the nine signed native packages and complete the 72-hour soak with
  twelve full load profiles, successful integrity checks and zero restarts.

## 0.7.1 — 2026-09-22

[Published release](https://github.com/alexhaberl/VaultLink/releases/tag/v0.7.1),
qualified with all nine packages and distro VMs and the full 72-hour soak.
See the [release checklist](docs/RELEASE-CHECKLIST-0.7.1.md) and
[publication evidence](release/publication-0.7.1.json).

- Include the rustls 0.23.45 handshake-validation fix for
  [GHSA-2mjx-qc3c-rqvc](https://github.com/rustls/rustls/security/advisories/GHSA-2mjx-qc3c-rqvc),
  rustls-webpki 0.103.15, and the associated TLS dependency updates missing
  from the immutable 0.7.0 packages.
- Include the merged dependency and pinned build-tool maintenance since
  0.7.0. Database schema 10 and native-package upgrade/rollback contracts
  remain unchanged.
- Audit the exact committed lockfile against a fresh advisory database at
  soak start, during qualification, and immediately before publication;
  retain the audit evidence and block publication on findings or audit failure.
- Prepare separate 0.7.1 qualification records, package checks, and soak
  version bindings.
- Retire the comparative 19-metric performance test for every release from
  0.7.0 onward, replacing the earlier one-release deferral. Baseline locks and
  comparative performance receipts are no longer required. Existing native,
  package, VM, load, latency, RSS, integrity, and 72-hour soak gates remain.

## 0.7.0 — 2026-09-16

- Limit glibc allocation arenas in the packaged service to reduce retained memory after concurrent transfer and database bursts. Preserve all RSS medians and growth limits in failed soak evidence and cover both failure paths with the real monitor finalization.
- Allow up to `max(15%, 24 MiB)` warm-to-final RSS growth, retaining the independent `max(5%, 4 MiB)` late-growth check and 256-MiB absolute cap; verify both absolute and relative boundaries independently from the collected metrics.
- Move optional audit and database timing logs to a bounded nonblocking telemetry worker so a slow log sink cannot stall the transfer writer or admission dispatcher. Preserve recent transfer phases across the regular log budget and include their bounded snapshot on admission failure; distinguish upload quota extensions from cleanup.
- Dispatch queued metadata and transfer database work independently of HTTP task polling, retaining FIFO admission, pool capacity, the shared one-second queue deadline, and cancellation-safe quota/audit handling.
- Record bounded slow database worker and ownership timings at INFO, with separate unsuppressed admission-failure timings and no request contents.
- Serve unprotected public metadata with one fresh share lookup when clean storage authority is immediately available; preserve revocation and password rechecks after waiting for storage authority or validating an unlock cookie.
- Service blocking database and filesystem completions promptly while bulk-transfer tasks keep local scheduler queues busy, retaining worker counts and deadlines; isolate transport log tests from unrelated tests consuming the global warning budget.
- Prioritize transfer progress in one existing database runtime slot while allowing general work to borrow it when idle, preventing queued metadata readers from starving serialized upload and lease writes without reducing idle read capacity or increasing the pool size and admission deadline.
- Retain a libcurl handle and worker process per load-test metadata client, isolating callbacks and avoiding per-request process churn under emulation while retaining fresh connections, workload, strict retry rules and transport failure evidence.
- Recheck transport writability before rejecting an elapsed write-idle deadline; retain stalled-write and absolute lifetime limits, and report pending I/O, poll gaps and recovered deadlines in bounded transport summaries.
- Preserve failed load-request timing, socket ports and actual attempt counts; add bounded server transport diagnostics and VM failure pressure/journal evidence without logging request contents.
- Reset the HTTP write-idle timeout when partial writes make progress, preventing active slow downloads from being cut off while retaining stalled-write and absolute connection deadlines.
- Add Settings → Updates for signed GitHub-release checks, confirmed native-package installation, durable restart status, and automatic-update preferences. Require live MFA, CSRF and committed audit records before dispatching privileged requests through a restricted local controller.
- Align the service-token name and expiration fields at their upper edge when help text wraps.

- Defer the comparative performance baseline to the next release after 0.7.0. Keep package identity, candidate gates, and the complete 72-hour soak mandatory; record the accepted deferral without claiming measured baseline qualification.
- Fix CIFS startup rejecting signed, encrypted Linux mounts: validate the kernel's signed `sec=` authentication mode and generate an explicit `sec=ntlmsspi` mount option. This also affects 0.6.0; local ext4 storage is unaffected by this defect.
- Check every tracked Rust file with the pinned formatter, including embedded fragments; remove the disabled public-page reference copy.
- Add preview/ZIP cancellation and raw-preview regressions, real server/TLS/shutdown process-smokes, merged unit/process coverage and measured local coverage floors.

- Share one cancellation-safe, one-second snapshot of displayed Share counts between both administrator pages; keep authorization and quotas live.
- Hold text preview memory and transfer reservations inside blocking reads through request cancellation; release them on completion, failure, panic or discarded results.
- Require three Unicode characters for nonempty Share searches in HTML/API/database access; preserve empty searches, literal matching and cursor order.
- Migrate schema 9 to 10 atomically with partial protected/exhausted and expiry indexes; bound nearby candidate probes and decrypt only the final page.

- Keep search/scan admission permits until blocking workers finish, including cancelled HTML requests.
- Share the administrator login IP budget across all usernames and Web/API; bound failed-login audit identities and historical audit projections.
- Retry transient safe path-resolution contention within a fixed budget and return `503` with `Retry-After: 1` when exhausted.
- Migrate schema 8 to schema 9 atomically with a pending-transfer index; use separate indexed cleanup statements and direct keyset predicates for share/monitoring pages.
- Bind performance evidence to the candidate commit, package binary and trusted workflow runs; separate candidate, performance, soak and final qualification phases and publish portable evidence bundles.
- Correct the WebAuthn storage description: public verification records are serialized, while private keys remain with authenticators.

- Added an authoritative release-state manifest and fail-closed 0.7.0 qualification ledger; corrected public documentation to identify 0.6.0 as supported and 0.5.0 as withdrawn, and recorded the verified signed tag, exact commit, immutable 21-asset release, and required gate evidence for 0.6.0.
- Added checksum-pinned Actionlint 1.7.12 on native amd64/arm64 CI, moved the Arch rolling guest commands into a ShellCheck-checked helper, and constrained the compensated RSA advisory exception to its exact dependency path and RS256 negative tests.
- Advanced the stable toolchain, canonical Docker smoke image, and native package-builder recipe to Rust 1.98.1; all nine builder-image locks are deliberately left `UNPROVISIONED` until the protected refresh emits reviewed replacements.
- Added instance-wide, hash-only `monitoring:read` service tokens with one-time credential display, optional expiry, bounded inventory, throttled last-use tracking, atomic security audits, administrator UI/API management, and a local revoke-all recovery command.
- Added bearer-authenticated, read-only monitoring endpoints for an instance summary and strictly redacted Share metadata while keeping every existing Share, file, administration, session, public, and HTML route outside the service-token trust boundary.
- Added schema 7 with transactional migration and validation, monitoring authentication/rate-limit/redaction coverage, and restore guidance requiring token revocation and reissue after an older manual database restore.
- Added schema 8 with a transactional, fault-injected 7→8 migration, normalized FTS5-trigram Share search maintained atomically with Share mutations, composite audit indexes, and keyset-based HTML audit pagination while preserving legacy `?page=` and API-v2 responses.
- Prevented queued upload and download writers from consuming all database runtime slots before reaching SQLite's single-writer lock; writer admission now precedes general database admission, with a shared one-second queue budget and cancellation-safe permit ownership.

## 0.6.0 — 2026-09-01

**Superseded and unsupported since 2026-09-16.** Upgrade to 0.7.0. The immutable
release assets remain available for authenticated rollback.

- Withdrew the public `v0.5.0` release and archive assets on 2026-08-25 while retaining its annotated tag, commit, workflow evidence, and historical checklist. Version 0.5.0 is unsupported and has no in-place migration path to 0.6.0.
- Replaced archive distribution with nine native packages: Debian 13 and Ubuntu 24.04/26.04 LTS DEBs on amd64/arm64, Fedora 44 RPMs on x86_64/aarch64, and one x86_64 Arch package built against the release-date snapshot.
- Added a declarative target manifest, digest-pinned per-distro builders and full-system guests, twice-clean package/SBOM reproducibility, package linters and allowlists, isolated QEMU gates, per-target 100-user gates, and the aggregate `vaultlink/packages`, `vaultlink/package-reproducibility`, and `vaultlink/distro-vms` release checks.
- Changed the signed updater to require a package-bound installation and to verify both the new and installed native release packages before an offline `dpkg`, `rpm`, or `pacman` transaction. Failure restores the complete old runtime and reinstalls the verified old package; unattended installation remains disabled by default and respects a stopped service.
- Changed release publication to exactly 21 project assets—nine packages and direct signatures, one deterministic all-target SBOM bundle, and a globally signed checksum manifest—with draft download verification before publication and permanent package-asset retention for rollback.
- Enabled repository-level immutable releases and made the tag workflow verify the published immutable state, preventing future 0.6.0+ package assets from being replaced or individually deleted.
- Fixed Git ownership validation for the containerized tag-publishing job and documented the controlled `v0.5.0` recovery publication.
- Refreshed the shared Rust 1.97.1 Debian container base digest for subsequent development builds.
- Preserved audit evidence below the retention cap by preventing negative SQLite deletion limits, and hardened package smoke cleanup so installed service identities survive its negative probes.
- Prevented concurrent transfer writers from exhausting the SQLite connection pool while waiting for the single WAL writer slot, and added an evidenced fail-closed SQLite storage qualification before every authoritative native package load gate.
- Corrected Fedora updater transactions and their full-system probe to retain `NoNewPrivileges=true` and SELinux `Enforcing` while avoiding RPM's incompatible scriptlet domain transition.
- Made the full-system gate tolerate unavailable non-Fedora LSM context attributes while still requiring Fedora's SELinux launcher context, and bounded forced-TCG transfers at 60 minutes without reducing the workload.
- Isolated Debian and Ubuntu full-system package tests from boot-time apt/dpkg maintenance without removing locks, replaced the runtime-integrity guard's fixed emulator-speed assumption with bounded stable-state polling, and synchronized policy-versus-upload tests at the actual finalizer boundary.
- Made the package-builder-based soak start trust only its exact ephemeral checkout before resolving commit-bound release gates.

## 0.5.0 — 2026-08-24

**Withdrawn and unsupported since 2026-08-25.** The annotated tag and evidence
remain for audit purposes, but its archive assets were removed. Do not install
or deploy this version.

This work was developed under the internal `0.4.9` hardening candidate. That candidate is not published or tagged; the first releasable artifact containing these changes is 0.5.0.

- Added server-authoritative request IDs, split liveness/readiness probes, a bounded descriptor-based DB/storage readiness check, and a 30-minute default administrator idle-session timeout with schema-4 activity tracking.
- Centralized WebAuthn RSA rejection at registration, persistence and authentication boundaries and documented the narrowly compensated `RUSTSEC-2023-0071` exception.
- Updated `h2` to 0.4.16 to address `RUSTSEC-2026-0258` and refreshed `http-body-util` to 0.1.5 before rebuilding the final release candidate.
- Added forward-only, transactional schema 1→2→3→4 migrations with durable migration history, fingerprint validation, share-list indexes, deliberate administrator-session revocation at schema 4, and complete binary/config/database/keyring rollback requirements.
- Added bounded cursor pagination for large directory and historical Share listings, immutable versioned-asset caching, explicit Argon2id parameters, and non-root container smoke execution.
- Partitioned administrator password-login limits so active accounts use isolated exact counters while unknown or invalid usernames remain in fixed process-local buckets.
- Made English the default UI language unless an explicit locale cookie exists, made backend/API error messages English-only, and moved the complete JSON API to `/api/v2` without a v1 compatibility router.
- Documented the SQLite/keyring, backup, host-log, audit, and network-rate-limit trust boundaries.
- Removed the privileged load-fixture staging race by moving every storage mutation to the unprivileged `vaultlink` account and adding no-clobber adversarial smoke coverage.
- Revalidated live MFA authorization at admin-upload publication and serialized public overwrite policy changes with quota commit and filesystem publication.
- Replaced unbounded tombstone retry tasks with one coalescing, lifecycle-managed cleanup coordinator.
- Added poisoned-lock recovery for unwind builds while retaining fail-fast `panic=abort` release behavior.
- Split public-upload and ZIP-transfer ownership into consuming prepared states and moved fuzz targets from copied models to the production request/share policy facade.
- Made the development storage boundary explicit: `internal_directory`, `require_mount`, `external_writers`, and `allow_external_writer_replace` are now mandatory configuration fields.
- Added immutable Debian package inputs, reproducibility checks, exact-commit soak evidence and version-consistency release policy.
- Added a fixed-boundary, root-only CIFS provisioner plus token-protected setup discovery that can use the hardened SMB share root directly while reserving an unreachable in-tree `.vaultlink-internal`, without granting the browser setup process mount privileges, with an explicit last-writer-wins opt-in for Replace uploads alongside external SMB clients.
- Added a container setup entrypoint that preserves VaultLink's loopback-only listener behind a distinct proxy port and carries the same connection across the setup-to-serve transition without a port collision.
- Centralized audit action names and retention priorities in a typed policy, promoted file uploads, replacements, upload-created directories and durability warnings to security priority, migrated existing rows with schema 6, and made security-priority eviction an explicit operator warning.

## 0.4.3 — 2026-07-14

- Prevented TOTP replay across concurrent sessions with an atomic per-admin counter claim (schema 11).
- Unified admin password validation across setup, CLI, UI and API, including the 1024-byte login boundary.
- Added HTTP header/body idle limits, bounded concurrent uploads, safer WebAuthn reauthentication, and hard share-password input limits.
- Added cumulative byte/file quotas for public upload shares and bound password-protected public uploads to their unlock session with a dedicated CSRF value.
- Hardened semantic pre-0.4.1 storage-layout migration and rollback gates, rejected downgrades through the upgrade entry point and roll-forwards through the rollback entry point, and removed obsolete UI/SecureFS compatibility symbols.
- Added a canonical per-storage lifetime lock, acquired before recovery and cleanup, with cross-process contention, backend-semantics, lock-file identity and locked-directory capability-handoff checks; overlapping serving instances and handoff replacements now fail startup.
- Bound SQLite, SecureFS, cleanup and mutation work to the validated storage directory capabilities, closed mount/path replacement races, and made rename/delete recovery durable across intent, publish, rollback and cancellation boundaries.
- Made successful login, MFA, logout, administrator, settings, audit-purge, share-unlock and WebAuthn mutations cancellation-safe; security-key deletion now validates the live MFA session and credential snapshot while replay claim, deletion policy and audit commit atomically.
- Added fail-closed upload policy epochs, persistent reservations and cumulative quotas, corrected transfer accounting before the first response payload, and bounded request, multipart, preview, Argon2, connection and response resources.
- Removed the remaining external certificate-renewal and staging deployment components, added regression policy against their return, and hardened release, upgrade and rollback gates around exact SemVer, binary/config/database pairing and readiness recovery.
- Rejected non-startable empty preview-extension configurations and fixed expiry-offset and growing-text-preview edge cases.
- Added WebAuthn ceremony-state invariants, injected deletion-cleanup retry tests, and production multipart-stream fuzzing.
- Capped accepted HTTP connections and in-flight response bodies, added systemd FD/task ceilings, rotated short share aliases during upgrades and retired their lookup path, removed the legacy CSS delivery path, and replaced the placeholder PNG with a real 32×32 favicon.
- Removed the deprecated `share_password_max_bytes` parser alias; schema 12 atomically renames the persisted runtime key while candidate TOML files must use `share_password_max_length`.

## 0.4.1 — 2026-07-12

- Added native Linux aarch64 support with dedicated Self-hosted amd64 and arm64 runners; architecture-independent Actions jobs run on arm64 and no workflow uses GitHub-hosted compute.
- Removed Windows host support and retained Windows-compatible filename rules for standard SMB clients.
- Added fail-closed external CIFS storage validation for mount identity, source, filesystem type, read-write state, SMB 3.1.1 encryption/strict-cache options, local SQLite separation and mount-race detection.
- Required every production deployment to declare and verify an exact active mount identity; setup and `init-admin` now reject unmounted fallbacks, network SQLite, unsafe ownership/modes and canonical data-path aliases before storing credentials.
- Split the visible shared tree from pre-provisioned sibling staging protected by server-side SMB ACLs; external-writer paths reject symlinks, nested mounts and overwrite publication.
- Moved uploads into protected flat staging with cross-directory atomic no-replace publication, rustix-backed `openat2`/`renameat2` operations and startup mutation probes.
- Made deletion recovery crash-safe by separating uncommitted pending entries from committed cleanup tombstones; rollback conflicts preserve both objects for operator recovery.
- Added architecture-specific archives, binaries, SBOMs, checksums and Minisign signatures for Debian 13 amd64 and arm64 releases.
- Upgrades and rollbacks now validate, back up, activate, restore and health-check matching binary/config/SQLite/keyring units under a shared maintenance lock.

## 0.4.0 — 2026-07-11

- Added WebAuthn/FIDO2 security keys such as YubiKey as an alternative admin second factor, with multiple named keys per account, password-confirmed enrollment, TOTP-protected removal, session-bound single-use ceremonies, and stable RP-ID/origin configuration.
- Added a German/English interface with explicit language selection, browser-language detection, localized server-rendered pages and locale-aware browser behavior.
- Added “My account” for current-user password changes and response-loss-safe, two-step MFA replacement that keeps the previous authenticator valid until the new code is confirmed.
- Added the local `recover-admin` break-glass command for atomic password and/or MFA recovery through SSH/host access, including session and pending-enrollment revocation plus secret-free auditing.
- Kept the privileged setup UI loopback-only while adding an explicit IPv4 SSH-tunnel workflow, clearer post-setup listen-address labeling, and hardened setup boundary validation.
- Bound Web and API session creation atomically to the still-current password hash and active administrator state so concurrent credential rotation or deactivation cannot create a stale session.
- Renamed the product tagline to “Secure file sharing”, restricted `init-admin` to initial bootstrap, and made CLI command/option parsing fail closed.
- Made the ZIP source-size and file-count limits independently optional with `0`, while retaining scan, overflow, ZIP64, and temporary-storage safeguards.

## 0.3.5 — 2026-07-11

- Rebuilt the server-rendered setup, admin, and public interfaces around a shared dark VaultLink design system with responsive navigation, accessible controls, inline SVG icons, and self-hosted assets.
- Added dedicated share creation, searchable and paginated link management, improved public download/upload views, mobile upload-only privacy, and a sequential multi-file upload queue with single-request fallback.
- Added UTC monthly transfer statistics for downloads, ZIP downloads, and previews, plus opt-in trusted-proxy-aware audit IP storage, display, and confirmed deletion.
- Added hardened admin uploads, richer audit details, improved setup mode/TLS field switching and filesystem pickers, and same-process transition from setup into the configured server mode.
- Corrected admin table, action-menu, date/time-picker, preview, form alignment, spacing, and long-value rendering issues found during visual QA.
- Simplified ZIP generation to always stream full ZIP64 records for every entry and archive while retaining the configured ZIP size, file-count, and scan limits.

## 0.3.2 — 2026-07-10

- Added admin-only directory creation and no-clobber file/directory renaming to the browser and session API.
- Added permanent recursive deletion with exact-name confirmation for non-empty directories, immediate tombstoning, bounded background cleanup, and restart recovery.
- Kept share paths consistent across renames and automatically deactivated active shares below deleted paths.
- Serialized storage mutations with share creation and upload publication, added audit events, and expanded Windows/Linux, database, UI, API, and cleanup coverage.
- Added exact-name delete-button gating with autofocus and serialized all background tombstone/startup cleanup through one global worker slot to avoid storage I/O bursts.
- Added filename/private-namespace and file-mutation/share-subtree fuzz coverage, executing all eight targets across four workers on the self-hosted arm64 runner.

## 0.3.1 — 2026-07-10

- Fixed UTF-8 mojibake in the admin and setup interfaces so German labels, punctuation, and icons render correctly.
- Added rendered-response and source-level regression checks for UTF-8 metadata and common Windows-1252/UTF-8 corruption patterns.
- Updated the pinned GitHub workflow actions to `checkout` v7 and `upload-artifact` v7.0.1, aligned the stable Rust, CI, Docker, and release toolchains on Rust 1.97.0, and added a policy check that keeps the stable image pins synchronized.
- Fixed release dry-runs on branch names containing slashes by deriving artifact versions from `Cargo.toml`, and validated every required dry-run output before artifact upload.
- Hardened upgrades with a bounded local HTTP readiness gate, exact candidate-version health responses, DNS/proxy-independent standalone-TLS probing, and verified automatic restore after readiness failures.

## 0.3.0 — 2026-07-10

- Added session-based JSON API under `/api/v1` for automated feature tests and future CLI integration.
- Extracted shared HTTP auth helpers for sessions, cookies, CSRF, runtime settings, blocking SQLite work, share unlock cookies, and audit logging.
- API and UI now share the same session/MFA/CSRF basis instead of maintaining duplicate authentication logic.
- Added API integration tests for login/MFA/session/CSRF, share creation, secret redaction, admin creation, and CSRF enforcement.
- Public API download/upload/preview/ZIP routes delegate to the existing secure streaming handlers to avoid duplicated filesystem and permission logic.
- Delegated API errors are normalized to JSON while successful streaming responses remain binary.
- Added API request policy fuzz target and manual GitHub fuzz gate.
- Bound public directory shares to per-share SecureFS capabilities. Descriptor-relative access now blocks sibling-share symlink escapes across listing, preview, download, ZIP, and upload while still allowing safe in-share traversal.
- Replaced RAM-built ZIP responses with bounded incremental ZIP generation, capped source reads, anonymous temporary-file spooling when capacity permits, and a backpressured direct-stream fallback.
- Added transfer grants and request leases in SQLite. Completed downloads count exactly once, including HTTP/1 responses that stop polling at `Content-Length`; aborted streams release reservations, Range resumes share one fixed 15-minute grant, and independent heartbeats protect slow or backpressured transfers without creating an indefinitely sliding free window.
- Made runtime setting updates canonical, all-or-nothing, restart-safe, and serialized across SQLite and memory. Production runtime URLs remain HTTPS-only.
- Made admin deactivation transactional so concurrent administrators cannot deactivate the final active account.
- Made first setup non-overwriting and recoverable across config/admin commit and TOTP response-loss windows; the initial TOTP recovery marker is removed only after explicit local confirmation.
- Added graceful server draining and resumable, cycle-aware background cleanup for stale private upload fragments. Batches continue fairly through large directories while an active-fragment registry protects uploads running in this process.
- Distinguished a published upload with uncertain directory-sync durability from a failed upload, preventing unsafe client retries after the destination is already visible.
- Hardened request handling with small default buffered-body limits, upload-only streaming limits, constant-memory multipart preamble/header guards, bounded field counts and metadata, cross-platform upload filenames, FIFO/special-file rejection, and literal-percent filename round trips.
- Directory listings, searches, and ZIP planning now count every raw directory item against their scan budget, including filtered fragments, symlinks, non-UTF-8 names, and special files, while continuation cursors avoid offset rescans.
- Fixed API-scoped unlock/transfer cookies, media-preview raw URLs, upload redirects, alias URLs, filtered pagination, and legacy per-share upload-limit parsing.
- Expanded concurrency, fault-injection, Windows, Linux/openat2, HTTP, restart, ZIP, setup-recovery, body-limit, and API integration coverage.
- Hardened upgrade and rollback scripts so backup, activation, health-check, and restore failures recover the previous running state instead of leaving VaultLink stopped.
- Pinned CI actions and build images immutably, added push/PR audits for both lockfiles, and made setup, API, upgrade, and rollback Docker smokes normal CI gates.

## 0.2.0 — 2026-07-08

- Linux storage access is descriptor-relative through `openat2` with `RESOLVE_BENEATH` and `RESOLVE_NO_MAGICLINKS`.
- Uploads use private temporary files, `fsync`, and `renameat2(RENAME_NOREPLACE)` publication.
- Added per-share upload conflict strategy: default uploads still reject name conflicts, while upload-capable folder links can allow explicit per-upload replacement.
- Added public upload error pages for validation failures, including blocked file types, conflicts, size limits, aborted uploads, missing filenames, unavailable target folders, and storage exhaustion.
- Added password-protected shares with Argon2id, one-hour unlock sessions, and per-share/IP throttling.
- Added paginated directory views, `HEAD`, and single-range downloads (`206`/`416`).
- Added local loopback-only setup UI for initial config and first admin bootstrap.
- Added admin UI for additional admins, runtime policy settings, and paginated audit events.
- Added folder breadcrumbs, bounded search, limited ZIP downloads, per-share upload limits, safe escaped text preview, and inline browser preview for allowlisted raster images and PDFs.
- Added UI polish: dedicated auth/public/admin shells, VaultLink logo/favicon, German date/time picker, decimal MB/GB units, mountpoint storage display, clearer buttons/switches, and removable Load display.
- Added transactional SQLite schema migrations and explicit rejection of newer schemas.
- Added standalone TLS certificate reload through `SIGHUP` for PEM files.
- Added optional built-in Let's Encrypt standalone TLS via `rustls-acme` and `tls-alpn-01`.
- Added manual fuzz targets for upload overwrite and upload validation policy in addition to path, range, filename, and preview path fuzzing.

This private release targets Debian 13 amd64. DEB packaging, ARM64 builds, public repository publication, Office/HTML/SVG/audio/video preview, and unbounded ZIP streaming are deferred.
