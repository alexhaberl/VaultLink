# VaultLink threat model

| Field | Value |
| --- | --- |
| Last reviewed | 2027-01-01 (0.7.5 publication review) |
| Review baseline | 0.7.5 signed release at `89b5a2175f18466f1f70013a43315a61287f71f3` |
| Applies to | 0.7.5 native packages, NixOS 26.05 and verified Docker/rootless/Kubernetes deployments |
| Companion documents | [Security policy](SECURITY.md), [0.7.5 release checklist](docs/RELEASE-CHECKLIST-0.7.5.md), [runner strategy](docs/GITHUB-HOSTED-RUNNERS.md) |
| Release state | [`release/release-state.json`](release/release-state.json): 0.7.5 supported (published 2027-01-01), 0.7.4, 0.7.3, 0.7.2, 0.7.1, 0.7.0 and 0.6.0 superseded, 0.5.0 withdrawn |

The [publication receipt](release/publication-0.7.5.json) records the
signed tag, native packages, fresh audits and public container verification.
The [0.7.2 receipt](release/publication-0.7.2.json) retains the final historical
72-hour soak measurements.

## 0.7.5 security review

The application and health listeners share a bounded shutdown deadline.
An interrupted client may still need to check the outcome of an upload.
Authenticated Unix sockets and mTLS retain their existing trust boundaries.
CIFS rollback removes only configuration files created by the failed setup
and preserves an existing mount on exclusive creation failure.

Build tools use checksum-verified crates and pinned dependency locks.
The [preparation review](release/preparation-0.7.5.md) records the package
builder comparison. The fresh evidence and pre-publication audits cover
the exact application lockfile. Passkey upgrade and rollback checks used
the signed 0.7.4 package and the frozen 0.7.5 package with schema 12.

## 0.7.4 security review

Only successful inline PDF responses on the three matched raw preview
routes allow same-origin ancestors. This includes partial responses to
range requests. Cross-origin framing stays blocked by both CSP and
`X-Frame-Options`. Other responses retain the default framing denial.
The [regression tests](src/web/tests/bug_regressions.rs) distinguish the
PDF bytes from the preview page, errors, images and downloads. Rendering
untrusted documents still relies on the browser's PDF viewer.

Configuration validation and the mTLS listener use Rustls 0.23.49 with
the same explicit AWS-LC provider and default protocol versions. The
listener still requires a trusted client certificate and checks the
configured fingerprints. ACME issuance, passkey storage and schema 12
remain unchanged.

## 0.7.3 security review

The new standalone TLS acceptor uses the hybrid group when advertised,
keeps the existing handshake timeout and separates ACME validation from
application traffic. The WebAuthn upgrade preserves the v1 credential
format and its algorithm allowlist. The package upgrade and rollback tests verified
registration, counter updates and authentication with the previous package. Timestamp handling
retains schema 12, UTC ordering and API representations. The 0.7.2 upload,
proxy and OCI residual conditions still apply.

The maintainer accepts the [retirement of multi-day qualification](docs/SOAK-RUNNER.md).
Slow memory growth or intermittent failures can escape shorter tests and
full-load p95 is diagnostic. Native strict latency, QEMU integrity, memory
and recovery checks, signed asset verification and two fresh audits remain
mandatory. The staging SSH bridge has no role in release authorization.

## Purpose

This document describes what VaultLink protects, which actors and systems are
trusted, how trust boundaries are crossed, and which residual risks are
accepted. It is an engineering threat model, not a claim that a deployment is
secure independently of its host, reverse proxy, storage server, or operating
procedures.

The model is intentionally organized around security invariants and concrete
abuse cases. `SECURITY.md` remains authoritative for supported versions,
operational requirements, the WebAuthn credential policy, and private
vulnerability reporting.

## Scope and security objectives

VaultLink is a single-process, Linux-only service that exposes an existing
mounted directory through administrator sessions and public bearer links, plus
strictly redacted read-only monitoring through instance-wide service tokens. It
stores policy and security state in a local SQLite database and protects stored
application secrets with an adjacent keyring. It supports a service-owned local
storage mode and a narrowly defined CIFS/SMB external-writer mode.

The security objectives are:

- confine every file operation to the capability and policy assigned to the
  administrator or public Share;
- preserve confidentiality and integrity of credentials, Share policy,
  application-owned secret state, and release signing material;
- make security-relevant database mutations and their required audit records
  atomic;
- bound attacker-controlled CPU, memory, connection, database, and filesystem
  work;
- fail closed when storage identity, configuration, key material, release
  inputs, or required evidence is missing or inconsistent;
- make accepted operational trust and residual risks explicit.

## Non-goals and trusted foundations

VaultLink does not claim to protect against:

- a malicious or fully compromised host root administrator, kernel, hypervisor,
  or GitHub control plane;
- physical access to an unencrypted host, backup, or storage device;
- an independently compromised reverse proxy or SMB server operating with the
  authority intentionally assigned to it;
- unlimited volumetric denial of service without upstream network controls;
- active-active operation or high availability for one storage-root and
  data-directory pair;
- audit immutability when events remain solely on the VaultLink host;
- direct changes made by an authorized external SMB writer bypassing VaultLink
  authentication, audit, link policy, and quotas;
- confidentiality after an administrator or recipient intentionally downloads
  or shares plaintext content.

The supported deployment trusts the exact Debian, Ubuntu, Fedora, or Arch
package target named in `docs/PACKAGING.md`, the Linux security primitives used
by VaultLink, the native package database, the configured TLS endpoint, the
audited local filesystem, and the operator-managed identities and ACLs
described in `SECURITY.md`. The 0.7.5 deployments additionally trust
the reviewed NixOS flake and host module or the OCI runtime, container engine,
or Kubernetes node and volume administrator. Required kernel primitives include
`openat2(2)`, `renameat2(2)`, and statx mount IDs. A derivative or different OS
release, storage driver, or container runtime is not assumed equivalent.

## Protected assets

| Asset | Required property |
| --- | --- |
| Visible storage content and names | Access only through the configured root, Share capability, and mutation policy |
| Administrator credentials and MFA state | Confidentiality, replay resistance, and authenticated lifecycle changes |
| Sessions, CSRF values, Share tokens, service tokens, and preview/unlock state | Unpredictability, correct binding, least privilege, protected transport, and revocation |
| Upload operation IDs and receipts | Unpredictability, owner binding, hash-only persistence, bounded lifetime, single-commit semantics, and honest unknown-outcome reporting |
| SQLite policy and accounting state | Transactional integrity, schema authenticity, and bounded resource use |
| `secrets.keyring` and encrypted database fields | Confidentiality, exact database/keyring pairing, and atomic rotation |
| Configuration, mount identity, and internal storage | Fail-closed validation and service-only modification |
| Audit records | Atomicity for required events, bounded retention, and honest trust-boundary documentation |
| Backups, old packages, and rollback units | Confidentiality and inseparable package/binary/config/database/keyring consistency |
| Source, dependencies, target manifest, builder/guest images, and workflow definitions | Reviewed immutable inputs and reproducible provenance |
| Minisign private key and publication token | Exposure only to the isolated tag-only publish job |
| Release artifacts, SBOMs, checksums, and evidence | Exact-commit integrity, architecture identity, and verified signatures |
| OCI image manifest and child digests | Binding to the signed release, both qualified architecture binaries, and the public pulled image |

## Threat actors and capabilities

| Actor | Assumed capabilities | Not assumed |
| --- | --- | --- |
| Unauthenticated network client | Send malformed, slow, parallel, and spoofed requests; guess credentials and bearer links | Host, proxy, or database access |
| Public Share holder | Exercise every operation permitted by a leaked or intentionally shared bearer link | Administrator privileges or access outside that Share |
| Monitoring service-token holder | Read the two redacted instance-monitoring resources at the fixed `monitoring:read` scope | Existing Share/file/admin/session/public/HTML routes, mutations, paths, capability tokens, URLs, aliases, or password hashes |
| Malicious uploader | Choose filenames, directories, metadata, multipart framing, upload IDs, sizes, timing, retry patterns, and cancellation behavior | Direct access to protected internal staging or another owner's operation |
| Authenticated administrator | Use all documented administrator operations and see all visible storage | Host root, keyring plaintext, arbitrary audit deletion, or release authority |
| Compromised administrator browser | Reuse browser-visible responses and submit requests within cookie and CSP constraints | Reading `HttpOnly` cookies without another browser compromise |
| External SMB writer | Modify visible content with the server-side rights explicitly granted to its SMB identity | Access to `.vaultlink-internal`, local SQLite/keyring, or VaultLink process memory |
| Reverse proxy | Terminate TLS and, when allowlisted, assert a validated forwarding chain | Application, database, storage, or signing authority |
| Local unprivileged user | Interact with host resources allowed by Linux permissions | `vaultlink` uid, root, protected files, or Docker-group authority |
| Container or cluster operator | Control image references, mounts, runtime settings, traffic routing, or pod scheduling within assigned infrastructure permissions | Independent integrity of a deployment they administer |
| Host or storage administrator | Control the system or service inside the documented trust boundary | Independence for tamper-resistant audit evidence |
| Repository contributor or dependency author | Propose source, workflow, lockfile, action, or container changes for review | Release tag authorization or repository-secret access by default |
| Compromised GitHub-hosted CI job | Control its ephemeral workspace, job-scoped token, and produced artifacts | Persistence into another job or access to signing secrets and write authority not assigned to that job |
| Authorized release maintainer | Change reviewed repository configuration and push the annotated release tag | Permission to bypass exact-commit, evidence, pin, or key checks without changing reviewed controls |

## System and trust boundaries

```mermaid
flowchart LR
    Internet["Internet clients"] --> Proxy["TLS / reverse proxy"]
    Proxy --> App["VaultLink process"]
    Admin["Administrator browser"] --> Proxy
    Monitor["Home Assistant / monitoring client"] --> Proxy
    App --> DB["Local SQLite + keyring"]
    App --> Storage["Mounted visible storage"]
    SMB["External SMB writers"] --> Storage
    App --> Journal["journald"]
    Journal --> WORM["Optional independent WORM sink"]

    Public["Public readers, forks, and pull requests"] --> Source["Reviewed source and pins"]
    Source --> Runners["Ephemeral native amd64/arm64 runners"]
    Runners --> Builders["Pinned distro builders + QEMU guests"]
    Builders --> Artifacts["Nine unsigned packages + evidence"]
    Artifacts --> Publish["Separate GitHub-hosted publish job"]
    GitHub["Protected environment, vars, tag authorization, and secrets"] --> Publish
    Publish --> Release["Signed public GitHub release"]
    Source --> Nix["Pinned NixOS flake + host build"]
    Release --> DockerPublish["Separate qualified OCI publish workflow"]
    Runners --> DockerPublish
    DockerPublish --> GHCR["GHCR multiarch index digest"]
    GHCR --> Runtime["Docker / Kubernetes runtime"]
    Nix --> Runtime
    Runtime --> App
```

| Boundary | Security decision |
| --- | --- |
| TB-01 Internet to TLS endpoint | The proxy/network layer handles volumetric defense and transport security; VaultLink still validates every application request |
| TB-02 Reverse proxy to VaultLink | Forwarding headers are accepted only after Unix peer-UID verification or a CA-validated and fingerprint-pinned client-certificate handshake; the chain is then validated right to left |
| TB-03 Bearer or administrator state to an operation | Session, Share, service-token scope, CSRF, MFA, expiry, permission, quota, mixed-auth, and route-isolation checks are performed before protected work |
| TB-04 VaultLink to SQLite/keyring | Local permissions, schema checks, keyring pairing, transactions, and required audit protect application state |
| TB-05 VaultLink to mounted storage | Descriptor-relative capabilities, mount identity, internal namespaces, and atomic publication confine filesystem effects |
| TB-06 External SMB writer to visible storage | External writers are trusted publishers but remain excluded from internal storage and local security state |
| TB-07 VaultLink host to external audit sink | The local host is not an independent witness; WORM forwarding is required when tamper resistance matters |
| TB-08 Reviewed source to GitHub-hosted CI | Full-SHA and digest pins, one declarative target manifest, ephemeral native jobs, target builders/guests, package allowlists, and reproducibility evidence constrain build inputs; GitHub's runner, registry, and artifact isolation remain trusted |
| TB-09 Public repository activity to secret-bearing publication | Public visibility grants read, fork, and pull-request access, not tag creation, environment approval, signing/policy secrets, or publication authority; publication additionally requires public visibility, an authorized version tag, the protected `release-signing` environment, and an admin-read proof that Immutable Releases is enabled |
| TB-10 Maintainer authorization to release | An annotated version tag must equal the approved `main` commit, the repository must be public, environment approval must succeed, and all exact-commit evidence must pass |
| TB-11 Upload client to durable operation | A random preissued ID is scoped to one administrator or Share, stored only by hash, and checked with current authorization; the durable commit phase prevents an uncertain response from being treated as a safe retry |
| TB-12 Signed source or release to new runtime | NixOS builds from a pinned signed tag; OCI publication follows an immutable signed native release and binds each architecture's public image binary to exact-commit qualification. Operators pin the resulting GHCR index digest and use matching deployment files |
| TB-13 Runtime to host state and storage | NixOS, Docker, and Kubernetes depend on private local SQLite/keyring state, an independently mounted storage root, one live instance, and a trusted host or node administrator; container isolation does not make writable volumes or the daemon an independent security boundary |

## Security invariants

These properties are intended to remain true across supported deployments and
the reviewed 0.7.5 design where applicable. A change that weakens one
requires an explicit threat-model review.

| ID | Invariant | Primary enforcement and evidence |
| --- | --- | --- |
| INV-01 | A user-controlled path never escapes its assigned storage capability | `src/path_security.rs`, `src/secure_fs/`, path and symlink-race fuzz/smoke tests |
| INV-02 | Required storage cannot silently fall back to a different or local directory | `src/storage_mount.rs`, exact filesystem/source/mount-ID checks, mount-race tests |
| INV-03 | Public upload staging is never writable through the visible namespace or an external SMB identity | protected `.vaultlink-internal`, server-side ACL requirements, upload and CIFS gates |
| INV-04 | Visible publication is atomic and never silently clobbers unless the explicit external-writer replacement risk is enabled | `renameat2` no-replace publication, overwrite policy tests, documented last-writer-wins exception |
| INV-05 | A required-audit database mutation cannot commit without its audit row | `src/db/required_audit.rs`, transaction rollback tests |
| INV-06 | A filesystem operation already made visible is never falsely reported as safely retryable after later audit or storage uncertainty | upload warning fields, terminal `outcome_unknown` for uncertain commits, persistent file-operation journal, recovery tests |
| INV-07 | Stored application secrets require the matching protected keyring and are validated before service operation | `src/db/keyring.rs`, startup decryption probes, rotation and restart tests |
| INV-08 | Unknown and known administrator usernames consume the same admitted Argon2 resource class | shared Argon2 semaphore and dummy hashing path in `src/http_auth.rs` and `src/services/auth/mod.rs` |
| INV-09 | An untrusted network or local peer cannot assert another client identity through forwarding headers | Unix `SO_PEERCRED` UID allowlist or mTLS client CA and fingerprint check, then right-to-left chain validation |
| INV-10 | WebAuthn accepts only Ed25519, ES256 and ES384 for registration and stored credentials | exact dependency/source policy, frozen-candidate checks, no RS256 advertising, persistence/authentication regression tests |
| INV-11 | Every release builder and guest is the exact reviewed digest declared for that target or the workflow fails before protected work | `release/package-targets.json`, image-refresh workflow, manifest validation, and supply-chain policy |
| INV-12 | Pull-request and non-publish jobs never receive signing secrets or release write authority, and cannot choose the environment that does | public-and-tag-only GitHub-hosted `publish` job, protected `release-signing` environment, direct GitHub variable lookup, job-scoped permissions |
| INV-13 | All 21 signed assets correspond to the exact approved commit and complete native package/reproducibility/VM evidence | release workflow gates, global checksums, all-target SBOM bundle, matching preflight checksums, exact tag-to-`main` equality |
| INV-14 | Missing Minisign material, target image provisioning, matrix evidence, release evidence, or immutable-release policy proof blocks publication | fail-closed aggregate gates, admin-read pre-publication checks, and unchecked release checklist gates |
| INV-15 | A package update cannot silently mix package database, candidate, active binary, or runtime state versions | root-only staged inputs and pinned Minisign key, exact install marker, signed new and old packages, offline dependency preflight and transaction, canonical frozen backup sources, authenticated package reinstall, preserved updater-config identity, post-recovery parity checks, and a root package/runtime `ExecStartPre` guard with bounded restart attempts before every service start |
| INV-16 | A service token authorizes only redacted monitoring reads and no credential-bearing or mutating route | strict single-header/mixed-auth parser, fixed `monitoring:read` scope, dedicated redacted SQL/DTOs, negative route inventory, response/log/diagnostics redaction tests |
| INV-17 | An upload ID cannot publish twice, cross owners, or turn an uncertain commit into an automatic resend | `src/upload_operation.rs`, `src/db/upload_operations.rs`, scoped hash-only records, request fingerprints, durable `committing` state, terminal `outcome_unknown`, and upload crash/retry tests |
| INV-18 | Public uploads cannot create unbounded new directories or publish after Share revocation | schema-11 per-Share directory accounting, storage mutation guard, authority recheck before publication, quota and revocation tests |
| INV-19 | Reverse-proxy application traffic cannot bypass authenticated peer transport | protected Unix socket with `SO_PEERCRED` UID allowlist or server/client mTLS with client-CA and leaf-fingerprint checks; loopback-only separate health listener and negative transport tests |
| INV-20 | A 0.7.5 deployment cannot claim supported provenance from a development build or mismatched runtime | exact signed tag, pinned Nix flake revision or GHCR index digest, same-tag deployment files, native NixOS/Docker architecture gates, and public OCI binary rechecks |
| INV-21 | A second workload cannot silently share VaultLink's state/storage pair | service-owned lock domain and mount checks, NixOS mount dependency, distinct Docker volumes or mounts, Kubernetes single replica with `Recreate`, and restart/recovery smokes |

## Threat register

Severity here describes the residual risk after the listed controls in a
correctly operated supported deployment. It is not a vulnerability score.
Each abuse case identifies the affected asset and operation; the actor and
boundary definitions above constrain the capabilities under consideration.
The invariant and verification sections provide the stable enforcement and
test evidence against which each case is reviewed.

### Authentication, sessions, and request identity

| ID | Abuse case | Controls | Residual risk and review trigger |
| --- | --- | --- | --- |
| TM-AUTH-01 | Credential stuffing or brute force against administrators or password-protected Shares | Argon2id, MFA, per-account/per-origin limits, fixed-size unknown-identity buckets, upstream connection limits | Process-local counters reset on restart and are not volumetric defense. Reassess if deployment omits proxy/network limits or restart behavior becomes remotely triggerable. |
| TM-AUTH-02 | Theft or replay of an administrator session, Share token, service token, unlock cookie, or preview state | Random bearer values, hash-only or encrypted persistence, expiry where configured, idle timeout where applicable, revocation, `HttpOnly`, `Secure`, `SameSite=Strict`, and HTTPS operational policy | A bearer value intentionally exposed to a recipient or compromised endpoint can be used until expiry/revocation; explicitly unlimited service tokens increase that window. Reassess token formats, clients, or browser storage. |
| TM-AUTH-03 | CSRF or cross-session state substitution | Session-bound CSRF values, Share-unlock CSRF, strict cookies, constant-time comparison, WebAuthn ceremony binding and single use; service credentials are header-only, CORS-disabled, read-only, and rejected when combined with a cookie | A fully compromised same-origin browser context remains authoritative. Reassess cross-origin behavior, accepted credential locations, or write scopes. |
| TM-AUTH-04 | Username enumeration or overload differences reveal valid administrators | Equal admission class for known/unknown users, dummy Argon2, bounded limiter state, normalized errors | Network timing cannot be made perfectly identical. Reassess after authentication-flow or Argon2 changes. |
| TM-AUTH-05 | A WebAuthn upgrade enables an unsupported RSA credential | RS256 is not advertised; persisted and runtime credential state is centrally rejected before use | Review changes to the algorithm allowlist, stored credentials and rollback compatibility together. |
| TM-AUTH-06 | A monitoring token reaches a privileged route or redacted monitoring data leaks Share capabilities | Exactly two mixed-auth routes, fixed scope bit, strict Authorization grammar, dedicated SQL projections and DTOs that omit token/ciphertext/path/alias/URL/password fields, complete negative route matrix | Monitoring still reveals operational counts and selected non-secret Share metadata. Reassess every new field, scope, route, or CORS behavior. |
| TM-NET-01 | Spoofed `Forwarded` or `X-Forwarded-For` changes rate-limit or audit identity | Authenticated Unix UID or mTLS client certificate, one validated client IP shared by limits and audit, right-to-left chain validation, malformed-chain rejection | An authorized but compromised proxy can assert client identity. Reassess proxy service integrity, certificate custody and forwarding topology. |
| TM-NET-02 | Cleartext traffic, TLS downgrade, or unsafe public binding exposes credentials | Production HTTPS validation, secure cookies, HSTS option, loopback defaults, documented proxy/standalone modes | TLS endpoint operation is outside VaultLink when a proxy terminates TLS. Reassess certificate source, bind mode, or proxy ownership. |
| TM-NET-03 | A local user connects to a proxy socket, or a remote peer forges forwarding headers before proxy authentication | Private socket directory and mode, kernel `SO_PEERCRED` UID allowlist, or mTLS CA and leaf-fingerprint validation before HTTP; separate loopback-only health listener | An authorized proxy process or stolen client certificate remains trusted. Rotations, UID/group changes, and proxy compromise require review. Network filtering alone cannot substitute for peer authentication. |
| TM-NET-04 | The temporary container setup HTTP endpoint or setup token becomes publicly reachable before production mTLS is active | Docker host-loopback port binding and SSH tunnel procedure; Kubernetes direct pod port-forward with unready Service, private setup token, and no external ingress until readiness and certificate checks | A cluster administrator or a user with pod-network access may reach the bootstrap listener. Operators must restrict pod networking and keep port-forwards private; setup is not a production authentication mode. |

### Filesystem, uploads, and external writers

| ID | Abuse case | Controls | Residual risk and review trigger |
| --- | --- | --- | --- |
| TM-FS-01 | Path traversal, symlink, magic-link, encoding, or rename race escapes the root or Share | One decode, strict relative-path policy, descriptor-relative `openat2`, `RESOLVE_BENEATH`, no magic links, no symlinks where required, identity rechecks | Kernel/filesystem correctness is trusted. Reassess for a new filesystem, platform, or path-decoding layer. |
| TM-FS-02 | A required remote mount disappears and exposes a local fallback directory | FD-pinned statx mount-ID lookup, exact active mount source/type/options, path-binding revalidation, and fail-closed startup/runtime gates; filesystem-specific raw/cooked device numbers are not treated as the mount-table key | A privileged host administrator can replace trusted state and is in the host boundary. Reassess mount topology. |
| TM-FS-03 | A malicious upload overwrites content, escapes staging, or survives cancellation unaccounted | Protected random `0600` staging, RAII cleanup, streamed multipart bounds, quota reservation, fsync, atomic publication, no-replace default | Disk exhaustion and authorized overwrite semantics remain possible within configured limits. Reassess upload pipeline or internal layout. |
| TM-FS-04 | An external SMB writer modifies content outside VaultLink policy or races publication | Dedicated SMB identity, SMB 3.1.1 signing/encryption requirement, strict mount policy, protected internal ACL, no symlink traversal, no-replace default | Direct writer changes intentionally bypass VaultLink audit/quotas. Explicit replacement mode accepts undetectable last-writer-wins loss. Reassess any new external-writer mode. |
| TM-FS-05 | Recursive delete, crash, or rollback leaves partial or ambiguous filesystem state | Staged tombstones, durable manifests, bounded restartable cleanup, identity checks, forward recovery | Operators may need to resolve fail-closed recovery entries. Reassess journal format or mutation sequencing. |
| TM-FS-06 | ZIP, search, preview, range, or streaming endpoints exhaust CPU, memory, descriptors, or storage | Global/per-peer semaphores, size/count/depth limits, constant-memory streaming, idle/deadline limits, bounded result sets | Limits protect the application, not upstream bandwidth. Reassess defaults with measured load and new content processors. |
| TM-FS-07 | A public uploader creates arbitrarily deep or numerous directories to exhaust inode, listing, or cleanup capacity | Path and multipart bounds, per-Share cap of 256 newly created directories, serialized missing-component count and quota booking before creation, fail-closed accounting | Direct external SMB writers bypass this quota; directories present at migration are not backfilled. A failed creation may consume quota to avoid undercounting visible state. Reassess cap and cleanup behavior after load evidence. |
| TM-FS-08 | Cancellation or a lost upload response leads to duplicate publication, overwrite, or an incorrect success/failure claim | Preissued owner-scoped operation ID, request fingerprint, durable `committing` transition, status lookup, terminal `outcome_unknown`, protected fragments, and browser queue that does not resend automatically | An unknown outcome may require manual inspection; the service cannot promise exactly-once filesystem effects across every crash boundary. Retained fragments and 24-hour receipts consume bounded space. |

### Database, secrets, audit, and recovery

| ID | Abuse case | Controls | Residual risk and review trigger |
| --- | --- | --- | --- |
| TM-DATA-01 | Theft of SQLite, keyring, configuration, or a complete backup exposes credentials and policy | Service-only ownership/modes, local-filesystem requirement, encrypted fields, protected backup procedures | Database plus matching keyring is a production credential. Host/disk encryption and backup custody remain operator responsibilities. |
| TM-DATA-02 | Power loss or concurrent operation corrupts key rotation or creates mixed secret state | Keyring locking, write-before-reencrypt sequencing, transactional row updates, startup decryption validation, rotation tests | Filesystem durability and host integrity are trusted. Reassess keyring format or rotation algorithm. |
| TM-DATA-03 | An administrator suppresses or rewrites evidence | Required audit is atomic with protected mutations; events mirror to journald; local retention is bounded and priority-aware | Host/root/log administrators can tamper with local evidence. Independently administered append-only or WORM forwarding is required for stronger assurance. |
| TM-DATA-04 | An old binary, mismatched configuration, swapped rollback input, or partial backup is activated after migration, or an older restore revives a revoked service token | Forward-only schema validation, inseparable four-file backup unit, canonical symlink-free `root:root` mode-`0700` backup subtree, exact `0700`/`0600` source modes, identity-and-hash freezing before use, maintenance lock, transactional upgrade/rollback, exact health/version checks; manual-restore runbook requires stopped-service revoke-all and reissue before traffic | Manual recovery by a trusted host administrator remains possible and powerful. Skipping the token step can restore bearer access. Reassess schema, backup layout, or deployment tooling changes. |
| TM-DATA-05 | Unbounded database, token, or audit growth causes denial of service | Bounded audit rows and retention, 64-entry service-token cap including expired rows, upload/transfer accounting, connection pool, busy timeout, bounded limiter state | Storage capacity still requires monitoring. Reassess after load tests or schema growth. |
| TM-DATA-06 | An upload ID is guessed, replayed by another owner, leaked in a URL, or retained indefinitely | 32-byte random IDs, hash-only storage, administrator/Share scope, current session or Share authorization on status and claim, no ID in prepared-form URLs, 24-hour result expiry, per-owner and global registration caps | A stolen ID plus current owner authority can inspect or retry within its lifetime. Database and protected logs remain sensitive even without plaintext IDs; recheck new clients and status fields. |
| TM-DATA-07 | A schema-11/12 migration, rollback, or partial restore loses upload accounting or operation state | Atomic forward migrations and schema-shape validation, paired binary/config/database/keyring backup, version checks, fail-closed unknown schema and recovery | The 0.7.1 binary cannot open schema 12; rollback needs its matching pre-migration backup. A restored old database can revive older policy state, so stop ingress and follow the recovery procedure. |

### Build, dependency, and release supply chain

| ID | Abuse case | Controls | Residual risk and review trigger |
| --- | --- | --- | --- |
| TM-SC-01 | A mutable action, tool, base image, distro snapshot/repository, or Rust dependency changes without review | Full action SHAs, per-target builder/guest digests, a QEMU-harness image/base lock with live-verified package closures for both architectures, fixed toolchain/tools, complete package locks or dated snapshots, Cargo.lock, policy checks, Dependabot review | Registry, upstream, maintainer, and cryptographic trust are not eliminated. Reassess pinning or package source changes. |
| TM-SC-02 | A vulnerable or malicious dependency enters the graph | Independent native audits, workspace and CI tool lockfile audits without advisory exceptions, SBOMs, duplicate policy, locked builds, fuzz/lint/test gates | Audits detect known advisories, not all malicious behavior. Reassess every exception and security-sensitive dependency update. |
| TM-SC-03 | A public contributor or compromised non-publish job reaches signing secrets, the release-policy token, or release write authority | Public visibility is not release authorization; release has no pull-request trigger, publish requires public visibility plus an authorized `v*` tag, and only the protected `release-signing` job receives job-scoped `contents: write`, signing secrets, and the repository-scoped read-only Administration token | GitHub configuration and authorized maintainers remain trusted. Reassess repository visibility, tag rules, environment protection, secret scope, or publication permissions. |
| TM-SC-04 | A compromised build job selects a malicious publish container | Publish resolves its image directly from the GitHub-managed repository variable, not another job's output; the image is digest-pinned and verified against the checked-in lock | A repository administrator can change the variable and is inside the release-authorization boundary. Reassess variable administration or environment protections. |
| TM-SC-05 | A runner, builder, QEMU harness, or guest tampers with a target package or its evidence before signing | Native per-target artifacts, twice-clean bit identity, package lint/allowlists, commit-bound QEMU base/package locks verified against the running harness, isolated full guests, internal hashes, exact-commit aggregate gates, and draft re-download verification | A coordinated compromise of evidence producers, the reviewed harness itself, GHCR, or the GitHub control plane remains outside the guaranteed boundary. Reassess artifact/evidence independence. |
| TM-SC-06 | A stale, unreviewed, or partial commit is released | Annotated tag must equal current `origin/main`; candidate, reproducibility, load, and release evidence are commit-bound; publication is tag-only | Maintainer and GitHub tag controls remain trusted. Any subsequent commit invalidates evidence. |
| TM-SC-07 | Missing builder, public key, private key, password, or immutable-release policy proof causes an unsafe fallback | `UNPROVISIONED`, empty/mismatched variables, missing `release/minisign.pub`, absent signing/policy secrets, a disabled immutable-release setting, or invalid evidence all fail closed before publication | The Administration token is repository-scoped and read-only; this intentionally blocks release readiness until explicit provisioning, with no fallback. |
| TM-SC-08 | A forged, redirected, downgraded, cross-distro, wrong-architecture, malformed, or power-interrupted package update gains root execution, serves mixed code, or prevents recovery | Fixed official GitHub path, HTTPS-only redirects, stable strict SemVer, root-only `mktemp` staging, pinned root-owned Minisign key, direct package signatures, signed global checksums, exact marker/OS/package-database binding, bounded safe package inspection, exact DEB dependency preflight and fail-closed configure-only continuation, signed Arch install/remove wrappers, exact payload version, verified old-package download, offline package-manager transaction, preserved `update.conf` presence and inode, complete restore, final version parity, and a fail-closed package/runtime guard with bounded restarts before every service start | GitHub availability and retention, the release signing key, host root, CA trust, native package manager, and installed updater remain trusted. A power loss is fail-closed but may require operator recovery from retained evidence. Key rotation is manual. Reassess repository ownership, asset retention/naming, package formats, signing, updater privileges, or release hosting. |
| TM-SC-09 | A maintainer script, unexpected package path, dependency, mode, package-manager hook, or systemd unit expands host authority | Format-specific linter, common positive allowlist, offline lifecycle smokes, no-autostart assertion, exact file inventory, signed Arch transaction wrappers, real update-unit/package-manager VM probes, exact bounded/ambient transaction capabilities with `NoNewPrivileges=true`, an inspected zero-capability `vaultlink` child, and an SELinux-enforcing Fedora guest | The root updater intentionally needs `ProtectSystem=false` and six capabilities across native package-manager execs; all usable capabilities are dropped at the candidate UID boundary, unrelated sandboxing remains enabled, transactions have 90-minute start and 30-minute stop ceilings, and signed allowlists plus parity checks are the write boundary. Native package-manager behavior and distribution policy remain trusted. Reassess every package layout, scriptlet, dependency, service unit, capability, hook, or sandbox change. |
| TM-SC-10 | A NixOS flake or module embeds secrets in the public store, builds from an unreviewed revision, or enables the native updater outside its package boundary | Signed tag and pinned flake lock, private config/SMB credentials outside the Nix store, static service user, mount dependency and systemd sandbox, disabled package updater, native amd64/arm64 build and booted local/SMB/upgrade guests | Nixpkgs cache, substituter trust, host configuration, and root remain trusted. The first NixOS release needs exact-commit gates and a matching tagged flake; a development checkout is not supported. |
| TM-SC-11 | A mutable OCI tag, altered child manifest, or mismatched deployment file serves a binary different from the signed release | Separate post-release publish workflow checks immutable release and exact tag/commit, consumes both architecture qualification receipts, compares public child binaries, verifies public multiarch pulls, and records an index digest; deployment guides pin that digest and same-tag Compose/manifest files | GHCR and its availability, container registry credentials, host/container runtime, and operator-selected digest remain trusted. The 0.7.1 release has no official image. Each later image requires independent publication checks. |

### Operations and availability

| ID | Abuse case | Controls | Residual risk and review trigger |
| --- | --- | --- | --- |
| TM-OPS-01 | Slow, parallel, or expensive requests exhaust the service | Layered connection/stream/upload/Argon2/ZIP/search/preview limits, request deadlines, body bounds, per-peer budgets; the 0.7.2 mTLS pre-handshake cap of 192 admits the required 150-client full-load burst while remaining below the 256-connection active cap | The higher handshake budget increases unauthenticated CPU exposure. The mTLS handshake default remains 10 seconds; an explicitly configured 10–180-second value above 10 is accepted only on loopback for the isolated TCG gate. A local peer can hold a handshake slot longer when that exception is enabled. Volumetric attacks and shared upstream exhaustion require proxy/network controls. Reassess handshake failures and CPU pressure during the final load profile. |
| TM-OPS-02 | Repeated process or package/runtime parity failure resets local defenses or makes the service unavailable | systemd hardening/restart policy, root package/runtime start guard, `StartLimitIntervalSec=1h`, `StartLimitBurst=3`, fail-closed startup, guest process checks, upstream rate limits | VaultLink is single-process and its rate-limit counters are not persistent. A remotely triggerable restart is a security defect requiring immediate review. Mixed package state remains unavailable until trusted operator recovery. |
| TM-OPS-03 | Host service privileges are used to attack the system | Dedicated user, empty capability set by default, restrictive systemd sandbox, narrow standalone capability override | Host root is privileged by design; GitHub-hosted CI isolation and the GitHub control plane remain trusted separately. Reassess service-unit overrides. |
| TM-OPS-04 | Operational privacy settings create misleading forensic expectations | Client-IP audit is opt-in, purge is constrained and audited, client IPs never mirror to journald | Privacy-preserving defaults reduce correlation. Operators must choose and document their lawful forensic requirements. |
| TM-OPS-05 | A container or pod starts against an absent mount, exposes setup or health to the network, or shares writable state with another instance | Distinct private state/storage mounts, mount identity checks, loopback-only setup exposure in Docker, separate local health listener, unprivileged UID, no capabilities and read-only root; Kubernetes uses one replica, `Recreate`, local PVs and explicit readiness | Docker daemon and Kubernetes node administrators can read or replace mounted state. `ReadWriteOnce` is not a single-process lock; pod scheduling, ingress, PV source and backup pairing require operator checks. |
| TM-OPS-06 | Rootless mode is mistaken for an unprivileged daemon, or an unsupported storage driver weakens mount/permission guarantees | Rootless-daemon check in smoke and operator procedure, Docker-managed separate local volumes, cgroup-v2 delegation check, same in-process mount and permissions audit | The dedicated rootless account, subordinate-ID configuration, volume backing filesystem, and host kernel remain trusted. Rootless CIFS bind mounts are not qualified by this variant. |

## Accepted residual risks

The following are explicit design decisions, not undisclosed guarantees.
Reconfirmed for 0.7.0 on 2026-09-04; each remains subject to its stated
condition and review trigger. These conditions still apply to 0.7.5.

| ID | Accepted risk | Required condition |
| --- | --- | --- |
| RA-01 | Login rate-limit counters reset on process restart | Reverse-proxy/network rate limiting remains deployed; no remotely triggerable restart is accepted |
| RA-02 | Local audit is not cryptographically chained or immutable | Regulated deployments forward to an independently administered append-only or WORM sink |
| RA-03 | External SMB writers bypass VaultLink auth, audit, quotas, and link policy | Writers are trusted publishers with separate SMB audit and lifecycle controls |
| RA-04 | Explicit external-writer replacement can lose a newer concurrent SMB change | `allow_external_writer_replace=true` is a documented operator opt-in |
| RA-05 | Share URLs and session values are bearer credentials | TLS, bounded expiry, recipient handling, revocation, and browser protections remain mandatory |
| RA-06 | Framework, Serde, SQLite, allocator, and response copies cannot all be guaranteed to be zeroized | VaultLink minimizes avoidable application-owned copies and protects host/process access |
| RA-07 | One process owns each storage/data pair and can be an availability bottleneck | Active-active operation is unsupported; backup, monitoring, and recovery are operational controls |
| RA-08 | Dependencies can gain new advisories after qualification | CI and fresh audits of the frozen lockfile reject advisories and warnings without exceptions |
| RA-09 | Host root, storage administrators, GitHub administrators, and the GitHub control plane retain powerful trusted roles | Access is restricted, reviewed, and separated where the supported deployment requires it |
| RA-11 | The supported source repository and release are public | Public users may read, fork, and propose changes but receive no implicit write, tag, environment-approval, signing-secret, or release authority; branch, tag, and environment protections remain mandatory |
| RA-12 | VaultLink does not operate APT, DNF, or Pacman repositories and depends on GitHub retaining old package assets | Repository-level immutable releases protect future published assets; whole package releases are never deleted, and updates fail closed when the authenticated old package cannot be obtained |

### Operational conditions for 0.7.5

The [release checklist](docs/RELEASE-CHECKLIST-0.7.5.md) records the verified
package, VM and public container results. The following conditions remain
binding after qualification.

| ID | Residual condition | Release review requirement |
| --- | --- | --- |
| CR-01 | An interrupted upload after entering `committing` may have changed storage or quota while the client sees `outcome_unknown` | Retain the terminal status, protected fragment and manual inspection path; verify crash, retry, quota and hash behavior before release. Do not advertise automatic exactly-once retry. |
| CR-02 | The host, Docker daemon, Kubernetes node/PV administrator, or NixOS substituter can replace runtime or state inside its assigned trust boundary | Verify pinned tag or digest, filesystem sources, service identity, private credentials, single-instance operation, paired backups and platform-specific gates. Do not infer support for other runtimes or storage drivers. |
| CR-03 | The GHCR image is published after the native release and has a separate availability and provenance path | Require the post-release public index/binary proof and document the digest actually pulled on both architectures before claiming official container support. |

### Closed historical risks

| ID | Closed risk | Closure evidence |
| --- | --- | --- |
| RA-10 | Release provisioning and final package/VM evidence were incomplete before the first supported package tag | Closed by the signed `v0.6.0` tag on exact commit `0d9d3f1e72c2b0aa57f3433c10457f4b7b9abdf8`, successful package/reproducibility/distro-VM/72-hour-soak/evidence-preflight gates, and the immutable 21-asset release recorded in `release/release-state.json` |

## Verification and evidence

Threat controls are verified through the normal repository gates rather than by
this document alone:

- `cargo fmt`, Clippy, locked tests, coverage, fuzz compilation/campaigns, and
  independent amd64/arm64 dependency audits;
- `tools/check-supply-chain-policy.sh` for workflow, pin, image, runner, and
  release invariants;
- Docker smokes for setup, API, package lifecycle, fixture privilege,
  root-helper, update, rollback, and recovery behavior;
- security-focused unit and integration tests for authentication, CSRF,
  WebAuthn, path handling, mount identity, upload publication, required audit,
  key rotation, and concurrency;
- schema-11/12 migration, upload-ID scope/replay/crash recovery, directory quota,
  proxy peer/mTLS, forwarded-header, and lost-response queue tests;
- NixOS native amd64/arm64 build and booted local/SMB/upgrade guests, Docker
  native architecture/rootless/Kubernetes smokes, and the separate public OCI
  digest/binary proof when those workflows succeed for the exact candidate;
- exact-commit nine-target package reproducibility, full-system VM, per-target
  load and upgrade evidence in `docs/RELEASE-CHECKLIST-0.7.5.md`.

The [preparation audit](release/preparation-0.7.5.md) precedes final
qualification. A successful evidence audit cannot replace the audit
immediately before publication.

## Review record

| Date | Baseline | Scope | Result |
| --- | --- | --- | --- |
| 2026-08-02 | `c11c5d2b7e61e4b30b20d4921315fcf31a86390e` | Initial 0.5.0 application, storage, deployment, CI, and release model | Trust boundaries, invariants, abuse cases, and accepted risks documented; open release gates remain fail closed |
| 2026-08-09 | `5efa3fdf6045753d7754cc98ef9192dfc1373cfa` | Public-repository release and migration from persistent self-hosted CI to ephemeral GitHub-hosted runners | Public visibility is explicitly not release authorization; publication requires public visibility, an authorized exact-main tag, the protected signing environment, pinned inputs, and complete evidence |
| 2026-09-01 | `0d9d3f1e72c2b0aa57f3433c10457f4b7b9abdf8` (`v0.6.0`) | Nine-target native-package distribution, package-bound authenticated updater, per-distro builders and full-system guests, immutable 21-asset release, and withdrawal of 0.5.0 | First supported package release; signed tag and all required commit gates verified, closing historical RA-10 |
| 2026-08-30 | Unreleased 0.7.0 monitoring implementation | Instance-wide `monitoring:read` tokens, redacted monitoring routes, schema 7, administrator lifecycle, local revoke-all recovery, and Home Assistant trust boundary | Bearer authentication is confined to two read-only projections; token plaintext and privileged Share fields remain excluded, and older manual restores require global token revocation/reissue before traffic |
| 2026-09-04 | Unreleased 0.7.0 review-findings implementation | Release-state truth, qualification ledger, workflow linting, security/performance findings, schema 8, and architecture gates | RA-01 through RA-09 and RA-11 through RA-12 reconfirmed for 0.7.0; release remains fail closed until the qualification ledger has no open entry |
| 2026-09-17 | Unreleased 0.7.1 preparation | TLS dependency fix, published-artifact gap, fresh security audits and release qualification | Schema and feature trust boundaries remain unchanged; the source fix does not repair immutable 0.7.0 packages. Performance and final soak qualification remain open; the existing residual-risk conditions still apply. |
| 2026-09-26 | `e71a9bb4fd58d5fbddbda06d115ed4865d59b81a` (unreleased 0.7.2 `main`) | Schema-11/12 directory quotas and upload IDs; authenticated Unix/mTLS proxy transport; NixOS, Docker/rootless, Kubernetes, and post-release OCI provenance | Updated TB-11 through TB-13, INV-17 through INV-21, TM-FS-07/08, TM-DATA-06/07, TM-NET-03/04, TM-SC-10/11, TM-OPS-05/06 and CR-01 through CR-03 against source, deployment files, docs, and workflow definitions. Fresh audit and release gates remain open; this source review does not qualify a release. |
| 2026-10-01 | `8354dcbe1abaf758ffb621dda6f43b8a49b991cf` (unreleased 0.7.2 pre-freeze) | Recheck source and build inputs after the mTLS load-budget and loopback timeout changes, soak admission-holder cleanup, Cargo/Debian dependency refresh, builder pins, and NixOS/Docker documentation updates | Rechecked TB-02 and TB-11 through TB-13, INV-17 through INV-21, TM-OPS-01, TM-SC-04/10/11 and CR-01 through CR-03. The 192 pending-handshake cap remains below the 256 active-connection cap; the 10-second default and loopback-only 180-second maximum bound the TCG exception. The Curl-holder regression test, preliminary PR architecture/package checks, fresh lockfile audit, and reviewed builder artifacts are recorded in `release/preparation-0.7.2.md`. No new residual risk is accepted; exact-commit gates, VM binding, 72-hour soak, and post-release public OCI proof remain required. |
| 2026-10-05 | `eef652c9d5bb6e7f9420a5a915a01458a54dd94f` (published `v0.7.2`) | Publication evidence reconciliation | Verified all exact-commit native/package/VM/Fuzz/NixOS/Docker gates, full 72-hour soak with twelve full profiles, fresh collection and pre-publication audits, immutable 21-asset release, and both public OCI binary/runtime proofs. CR-01 through CR-03 retain their operational conditions; no new residual risk is accepted. Evidence: `release/publication-0.7.2.json`. |
| 2026-12-13 | `b854c5b65be78880ef90a907cd5be072bb49becf` (published `v0.7.3`) | TLS, passkey and timestamp compatibility, verification of INV-20, TM-SC-11, TM-OPS-01 and CR-01 through CR-03 | All 14 commit gates, both fresh audits, package verification and both anonymous GHCR pulls passed. QUAL-006 records the accepted loss of multi-day coverage and strict full-load timing. See [the receipt](release/publication-0.7.3.json). |
| 2026-12-14 | `1a70f6fcacc314dc12f6f066281c826260fbfa79` (published 0.7.4) | Same-origin framing for inline PDFs and explicit mTLS provider | All 14 commit gates and both audits passed. The [receipt](release/publication-0.7.4.json) records the signed packages and both anonymous GHCR checks. |
| 2027-01-01 | `89b5a2175f18466f1f70013a43315a61287f71f3` (published 0.7.5) | Proxy shutdown, CIFS rollback and build-tool locks | All 14 commit gates and both audits passed. The [receipt](release/publication-0.7.5.json) records the signed packages and both anonymous GHCR checks. |

## Review triggers

Review and update this model when any of the following changes:

- supported operating system, architecture, kernel primitive, filesystem, or
  deployment topology;
- TLS termination, reverse-proxy trust, client-identity processing, or public
  binding behavior;
- authentication, MFA, recovery, bearer token, cookie, CSRF, or session model;
- cryptography, keyring format, encrypted fields, secret lifecycle, or the
  WebAuthn credential algorithm allowlist;
- storage capability, mount validation, upload publication, external-writer,
  overwrite, upload-operation state, directory quota, delete, backup,
  migration, or rollback semantics;
- audit atomicity, event retention, privacy settings, journald forwarding, or
  regulatory evidence requirements;
- repository visibility, runner trust, workflow permissions, artifact flow,
  builder image selection, repository variables, signing keys, branch/tag rules,
  environment protection, Nix flake lock, OCI image/index digest, GHCR
  publication, runtime privilege, persistent-volume layout, or release evidence;
- a new advisory, security incident, remotely triggerable restart, failed
  invariant, or material load-test result.

Every review should record the date, relevant commit, changed assumptions,
affected threat and invariant IDs, and the tests or operational evidence used
to accept the resulting residual risk.
