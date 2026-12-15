# Architecture and security internals

[Back to README](../README.md)

This reference describes the supported **0.7.4 release** and identifies
differences from earlier releases where relevant. Versions 0.7.2 through 0.7.4
share database schema 12 and the same passkey storage format.
For supported versions and vulnerability reporting, see
[Security Policy](../SECURITY.md).

## Security model

The project-wide [threat model](../THREAT_MODEL.md) maps protected assets,
attacker capabilities, deployment and release trust boundaries, testable
security invariants, and explicitly accepted residual risks.

Successful security-relevant SQLite mutations and their audit rows share an `IMMEDIATE` transaction. An audit failure rolls back the mutation; the JSON API returns `503 audit_unavailable`. Rejected logins and other observations remain best effort because there is no domain mutation to roll back.

If a file operation is already visible in the filesystem, later audit or storage durability uncertainty is not reported as a failed operation. Upload JSON uses the ordered `warnings` array to distinguish `storage_durability_uncertain` from `audit_durability_uncertain`; the deprecated singular `warning` field remains an aggregate compatibility signal. The queue checks the registered operation status after a lost, unreadable, or contradictory response and never resends automatically. Public upload directory audit entries have no guaranteed later backfill, so upload warnings ask the user to check the result manually. Rename/delete operations remain in the unchanged SecureFS journal and are completed once as actor `system` without a client IP.

Application-owned password, TOTP, and Share-secret buffers use a zeroizing wrapper without general `Clone`, `Display`, or `Serialize` implementations. Unavoidable copies are explicit. Framework, Serde, SQLite, formatting, and response buffers cannot all be guaranteed to be wiped; this measure reduces lifetime and avoidable copying.

- File access is descriptor-relative on Linux. `openat2(RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS)` confines administrator access to the storage root and public access to a per-share directory or file capability. Co-writer mode also uses `RESOLVE_NO_SYMLINKS`. VaultLink refuses to start on a kernel without the required APIs.
- Relative user paths are validated after exactly one HTTP decode and reject absolute paths, `..`, backslashes, and NUL. Upload names also follow a cross-platform policy so Windows prefixes and reserved names cannot escape the target directory.
- Uploads are written to random `0600` temporary files in protected internal staging, flushed and synced, then atomically published with `renameat2(RENAME_NOREPLACE)`. With `external_writers = true`, overwrite remains disabled by default in the UI, API, and upload path. The separate `allow_external_writer_replace = true` opt-in accepts last-writer-wins behavior and its risk of losing a newer parallel SMB change.
- Abandoned upload fragments and only committed delete tombstones are removed in resumable background batches. Uncommitted deletes and rollback conflicts remain recovery entries instead of risking data loss at restart.
- Administrator passwords use Argon2id. Password verification is followed by TOTP or a registered WebAuthn/FIDO2 security key such as a YubiKey. Sessions are random server-side bearer tokens whose hashes are stored in SQLite; `session_hours` is the absolute cap and `session_idle_minutes` defaults to a 30-minute inactivity limit.
- Since 0.7.0, instance-wide service tokens are restricted to the fixed `monitoring:read` scope. VaultLink stores only a SHA-256 hash, displays the random token once, accepts it only in the `Authorization` header on the two monitoring routes, and never grants it access to existing Share, file, administration, session, public, or HTML routes.
- Cookies are `HttpOnly`, `SameSite=Strict`, and `Secure` in production.
- Mutating administrator actions require CSRF. Login and Share unlock are rate-limited. Login counters are process-local; reverse-proxy or network limits are still required for volumetric attacks.
- In reverse-proxy mode, VaultLink authenticates the connection through a protected Unix-socket peer UID or an mTLS client certificate before evaluating forwarding headers. `trusted_proxies` only restricts additional intermediate hops in an authenticated forwarding chain. A single validated client IP is reused for limits and audit records.
- Security headers include CSP, `X-Content-Type-Options: nosniff`, frame protection, Referrer-Policy, Permissions-Policy, and HSTS on HTTPS only.
- Audit data is stored in a SQLite index with a periodic retention target of 100,000 rows. Cleanup runs hourly, so the index can exceed that target between runs. Its optional structured journald mirror and DB timing diagnostics use one separate telemetry worker with a queue of 64 events. A slow output sink cannot block database admission or retain transfer capacity; a full queue drops optional output and reports cumulative loss when the sink recovers. Controlled shutdown waits at most 250 ms for this output. Optional audit fields are limited to 1,024 UTF-8 bytes each and marked when truncated; the required SQLite records retain their existing bounds and transactional guarantees. SQLite retention removes routine events before security-priority events and warns if capacity pressure reaches security events; priority controls eviction order but is not indefinite or tamper-proof retention. journald has an independent host retention policy that operators must size for their forensic requirements. Passwords, TOTP secrets, session tokens, Share tokens, and client IPs are not written to journald.

File links are `download_only`; upload permission applies to directories. Without external writers, an existing file can be replaced only when an administrator enables replacement for that upload link and the public uploader explicitly confirms it. Directory shares support bounded incremental ZIP64 downloads, search, subdirectory uploads, and previews when download permission is present. Small default body limits protect buffered form and JSON routes. Upload routes retain a large streamed body limit behind a constant-memory multipart guard. Upload-only shares never list content or allow preview/download.

## Project layout

```text
VaultLink/
├── src/
│   ├── main.rs             CLI, server startup, TLS/ACME
│   ├── cli/, server/       command parsing, recovery, listeners, shutdown
│   ├── config.rs           TOML and startup validation
│   ├── api.rs              stable JSON API facade and /api/v2 router
│   ├── api/                authentication, files, shares, admins, settings, public handlers
│   ├── auth.rs             Argon2id, TOTP, rate limiting
│   ├── cifs_provision.rs   privileged, tightly scoped CIFS/systemd provisioning
│   ├── db.rs               database facade, shared types, transaction core
│   ├── db/                 auth, share, transfer, settings, audit operations and keyring
│   ├── file_ops.rs         transactional rename/delete operations
│   ├── http_auth.rs        shared session, cookie, CSRF, and audit helpers
│   ├── i18n.rs             server-side German/English localization
│   ├── multipart_guard.rs  streaming multipart-header bounds
│   ├── path_security.rs    path validation
│   ├── secure_fs.rs        SecureFS facade for openat2/renameat2
│   ├── secure_fs/          capability, identity, journal, upload, recovery components
│   ├── sensitive.rs        zeroizing SecretString abstraction
│   ├── services/           transport-neutral auth, share, admin, file services
│   ├── state/              typed route dependencies and shared state
│   ├── share_search.rs     shared Share-search validation
│   ├── storage_mount.rs    mount and SMB trust boundary
│   ├── range.rs            single HTTP byte-range parser
│   ├── proxy.rs            trusted proxy headers
│   ├── runtime.rs          SQLite overrides for policy settings
│   ├── setup.rs            local bootstrap setup UI
│   ├── ui.rs               shared styles, icons, UI components
│   ├── webauthn.rs         WebAuthn ceremony state and credentials
│   ├── web.rs              stable HTML facade, router, API re-exports
│   └── web/                middleware, rendering, browsing, transfer, upload domains
├── config/                 example configurations
├── deploy/                 systemd, Caddy, signed updates, upgrade/rollback
├── packaging/              deterministic DEB, RPM, and Arch package inputs
├── release/                declarative target and immutable image manifest
├── docs/                   upgrade, rollback, release gates
├── fuzz/                   path, range, multipart, preview, upload, API-policy fuzzing
├── Makefile
└── Cargo.toml
```

## Data and persistence

The following table inventory describes the 0.7.4 release schema (version 12).

SQLite provides unique aliases, concurrent sessions, atomic transfer limits, and crash-safe transactions. WAL is enabled. Core tables include `admins`, `sessions`, `service_tokens`, `shares`, `public_unlock_sessions`, `public_preview_sessions`, `public_transfer_grants`, `public_transfer_leases`, `public_upload_usage`, `public_upload_reservations`, `upload_operations`, `runtime_settings`, `audit`, `transfer_monthly_counts`, `transfer_statistics`, `admin_mfa_enrollments`, `admin_webauthn_credentials`, `admin_totp_replay`, `vaultlink_schema`, and `vaultlink_schema_migrations`.

`shares.max_upload_size` is the optional per-file limit; `NULL` uses the global runtime limit. Upload shares also have cumulative `max_upload_total_size` and `max_upload_files` limits, with baseline defaults of 100,000,000,000 bytes and 1,000 fail-closed accounted files. A separate per-share cap permits at most 256 newly created upload directories after the schema-11 migration. The upload finalizer counts missing directory components while holding the storage mutation guard, then books that count with the byte/file quota before creating directories. Existing directories require no directory quota. Byte, file, and directory usage are recorded atomically before visible publication; if publication or directory creation later fails, quota use deliberately remains so a visible file or directory can never be unaccounted. Existing directories at migration time are not backfilled into this counter.

Streaming uploads reserve quota ahead in adaptive 1, 2, 4, then at most 8 MiB
steps, based on bytes already received. This reduces durable reservation
transactions for large uploads. The same SQLite write transaction chooses the
preferred target or, when it does not fit, the exact required bytes. Concurrent
uploads cannot overbook the cumulative quota. Compared with the former 1 MiB
steps, an upload may temporarily hold more unused quota (less than 8 MiB ahead
of the current chunk), so scarce quota is not distributed identically. The
per-file maximum still applies. Heartbeats keep the existing reservation size;
the five-minute heartbeat and fifteen-minute expiry remain unchanged. Cancel
and expiry release the reservation, and successful accounting releases unused
reserved bytes. Authority and policy epoch are checked on extension and again
before publication, including when an upload finishes inside its existing
reservation. Ahead reservation never authorizes publication after revocation.

The superseded 0.6.0 release uses schema 6. Fresh installations of the superseded 0.7.1 release create schema 10 and version-2 through version-10 migration records. The supported 0.7.4 release creates schema 12 and migrates valid schema-1 through schema-11 databases through atomic `IMMEDIATE` transactions; schema 3 adds the bounded share-listing indexes, schema 4 adds administrator-session activity tracking while revoking pre-migration sessions, schema 5 adds audit-retention priority, schema 6 applies the centralized audit policy to existing upload-related records, schema 7 adds hash-only monitoring service tokens, schema 8 adds normalized trigram Share search plus composite audit-pagination indexes, schema 9 adds an index for pending transfer cleanup, schema 10 adds partial indexes for protected and exhausted Shares plus expiry indexes, schema 11 adds the per-share upload-directory counter, and schema 12 adds hash-only upload operation receipts. Future, unknown, corrupt, and non-empty unversioned schemas are rejected. Migrations are forward-only; rollback restores a matching old binary/config/database/keyring backup from before the schema-12 migration. Schema 12 and mandatory preissued upload IDs ship together.

An upload operation is scoped to an administrator or Share ID. Its `processing` phase can be retried after an interrupted receive; entering `committing` is durable before visible changes. Startup recovery turns an unfinished commit into terminal `outcome_unknown` instead of blindly republishing. Results expire after 24 hours; in-progress finalizers are retained. Registration is bounded to 64 unused IDs and 4,096 total operations per owner, with global limits of 4,096 unused and 65,536 total. The upload queue lives only in browser memory and requests an ID for each file when its first send begins.

Concurrent filesystem renames can temporarily prevent a confined lookup.
VaultLink retries that lookup at most eight times without weakening path
confinement. Exhausted contention returns HTTP `503` and `Retry-After: 1`;
JSON file/transfer endpoints use error code `storage_busy`. Clients may retry
reads after that delay. An already-started transfer retains its existing
partial-response and retry semantics.

The database defaults to `/var/lib/vaultlink/data.sqlite`; its required matching keyring is `/var/lib/vaultlink/secrets.keyring`. Both must be owned by `vaultlink:vaultlink` with mode `0600`. The database contains encrypted secrets, but the matching keyring can decrypt them, so the pair and every complete backup are production credentials.

Install a newer signed native package through the package-bound updater:

```sh
sudo vaultlink-update check
sudo vaultlink-update install
```

Do not call the packaged upgrade helper with a raw binary. The updater verifies
the package, signatures, package database, candidate, and rollback package
before the helper can activate anything. Every verified backup and automatic
restore contains the matching binary, `config.toml`, SQLite database, and
`secrets.keyring`.

Signed update, restore, and rollback details: [docs/UPGRADE-ROLLBACK.md](../docs/UPGRADE-ROLLBACK.md).

## UI and authentication

The administrator UI includes login, MFA, files, Shares, administrators, settings, audit, and My account. Users can reauthenticate to change their password, replace TOTP in two stages, and register multiple WebAuthn/FIDO2 security keys. Hardware MFA is enabled only with at least two registered keys; the set cannot be reduced from two to one. TOTP and the local SSH recovery path remain available.

WebAuthn credentials are bound to RP ID and browser origin. Registration must use the final public HTTPS URL. The setup tunnel on `127.0.0.1:8090` is only for bootstrap/TOTP and cannot register a key for the later public domain.

Setup, login, administrator, and public pages support German and English. A valid `vaultlink_locale` cookie selects the language; without it, English is always used and `Accept-Language` is ignored. The DE/EN switch stores the cookie for one year. Dynamic usernames, filenames, aliases, and audit values are never translated.

Text previews use an extension allowlist and escaped `<pre>` output. Image previews use an allowlist, fixed content types, and `nosniff`. PDF previews are served as `application/pdf` inline without server rendering. Public raw previews require a short-lived Share/path-bound token. Counted transfers are committed before the first nonempty chunk is released, or at completion for an empty stream; an interrupted transfer can already count. Range requests share a fixed 15-minute resume grant that repeated requests cannot extend indefinitely.


Public transfer leases revalidate the current password policy and the independent unlock session in the same SQLite transaction that starts the lease, before reusing a resume grant. HEAD availability uses the same authorization predicate without creating a lease. Already-opened leases may finish after a password change.

Response capacity is shared by the request, response body and associated blocking file workers. A cancelled HTTP request does not release the global, peer or public stream slots while its open, read, seek, ZIP or preview work is still running. Workers use the already acquired capacity; they do not acquire another stream slot. Directory enumeration and metadata failures propagate through lists, search, snapshots and ZIP planning. Explicit private-name and confinement filters remain hidden. ZIP generation limits each source to its planned size and rejects observable growth or shrinkage before completing the archive; equal-size concurrent edits are not a filesystem snapshot.
