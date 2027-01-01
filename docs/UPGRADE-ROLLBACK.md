# Upgrade, backup, and rollback

The signed-tag NixOS 26.05 flake uses a separate, guided upgrade and recovery
procedure in the [NixOS guide](NIXOS.md#guided-upgrade-and-recovery). The
native package updater below does not manage NixOS installations.

VaultLink 0.7.5 supports upgrades only between native packages for the exact
same distribution, release, and architecture. There is no supported adoption,
upgrade, or migration path from the withdrawn 0.5.0 archive installation. A
markerless or mismatched installation fails closed before package files or
runtime state are changed.

Upgrading from 0.7.4 preserves schema 12, configuration and existing
passkeys. Back up the database, keyring, configuration and shared files
as a consistent set. Verify passkey authentication and public share access
after switching versions.

The supported 0.7.5 binary creates schema 12 and migrates supported schemas
1 through 11 forward in atomic `IMMEDIATE` transactions. Schema 11 adds
per-directory upload counters, and schema 12 adds upload operation receipts.
A failed step rolls back to the validated previous schema and migration history.
The 0.6.0 binary uses schema 6; both 0.7.0 and 0.7.1 use schema 10 and cannot
open schema 12.
Rollback restores the matching pre-upgrade binary, configuration, database
and keyring backup; never downgrade
`PRAGMA user_version` in an operational database.

The 0.7.2 upload-ID change advances the schema from 11 to 12 in
the same deployment that makes preissued upload IDs mandatory. Older clients
must request a fresh ID before each logical upload. To return to a binary that
supports only schema 11 or earlier, restore its matching database and keyring
backup taken before the schema-12 migration. Changing the version pragma or
dropping the operation table is not a rollback procedure.

Share searches now require at least three Unicode characters after trimming;
empty searches still list all matching Shares. A shorter nonempty search returns
HTTP 400 in HTML and API v2. The HTML form preserves the input and explains how
to correct it. The existing byte limit, ordering and cursor format are unchanged.
Displayed available/protected counters may lag by one second. Authorization,
expiry and transfer quotas continue to read current database state.

## GUI updates starting with 0.7.0

Native-package installations expose **Settings → Updates** in the
administrator GUI. Check for a stable GitHub release, review the version and
restart notice, then confirm installation. The page reconnects after a restart
and retrieves the host's persisted job status. Automatic updates can be enabled
or disabled there as well; changing the preference requires the native updater
to be idle. The published 0.6.0 GUI does not include these controls. Containers
and manually started development builds without the native host controller
display unavailable controls.

The web process remains unprivileged. The existing root startup guard first
verifies package/runtime parity, then starts a fixed transient
`vaultlink-update-control.service`. Its local Unix socket accepts only the
VaultLink service identity and only status, check, confirmed install and
automatic-preference operations. Each mutation requires a live MFA session,
CSRF validation and a committed audit event before dispatch. Installation runs
in a separate `vaultlink-gui-update.service`, survives the web service restart,
and retains the existing Minisign, backup, readiness and rollback checks.
The confirmed version must still be the latest release when installation
begins. Status is retained under `/var/lib/vaultlink-update-control`; failures
can be diagnosed with `journalctl -u vaultlink-gui-update.service`.

### Verify shutdown settings after updating from 0.7.4

The reverse proxy listeners share a 25-second shutdown deadline. If you
maintain custom Compose or Kubernetes files, compare their shutdown grace
periods with the 45 seconds in the signed 0.7.5 examples. A transfer that
outlasts the deadline may still be interrupted. Verify the destination
before retrying an upload with an unknown outcome.

### Verify PDF previews after updating from 0.7.3

1. Make a [paired backup](#the-indivisible-runtime-backup) and pause transfers before
   the service restart. Sign in with MFA and open **Settings → Updates**.
2. Select **Check for updates**. Review the offered version and confirm
   **Install update**. After reconnecting, check the installed version and
   the completed job status.
3. Open a small test PDF in the file manager. If you also use public
   previews, try a separate test share with enough download quota.
   Confirm that the viewer renders the document and accepts page changes.

If the viewer stays blank, check the PDF preview setting and
size limit, then inspect the [raw PDF response](API.md#inline-pdf-previews)
in the browser's network panel. An extra frame restriction at the proxy
can block the viewer. Preserve VaultLink's per-response policy and avoid
globally relaxing framing protections. Keep share URLs and cookies private.

## Installation and package identity

The native package owns the release candidate at
`/usr/lib/vaultlink/package/vaultlink`; the activated runtime remains
`/opt/vaultlink/vaultlink`. The root-owned
`/usr/share/vaultlink/install-method.env` marker binds the installation to:

- package format (`deb`, `rpm`, or `pkg.tar.zst`);
- exact `ID` and `VERSION_ID` from `/etc/os-release` (Arch uses
  `rolling`);
- package-manager architecture; and
- the package database name `vaultlink`.

The marker, package database, candidate version, active binary version, and
health version must agree. They are checked before and after every update.

Package installation never creates or replaces
`/etc/vaultlink/config.toml`, never enables or starts
`vaultlink.service` or `vaultlink-update.timer`, and preserves both the
intentional absence of `/etc/vaultlink/update.conf` and an existing valid file
without changing its inode, bytes, owner, mode, or modification time. Removal
preserves configuration, database, keyring, service identity, logs, mounts,
and backups.

For a first Debian or Ubuntu installation, the administrator must read the
exact `Depends` field from the already Minisign-verified, root-staged DEB and
prove every named package is in the `installed` state before running
`dpkg -i`. This preflight is offline. If `dpkg -i` nevertheless fails for a
missing dependency after leaving `vaultlink` unpacked, leave VaultLink
inactive, install the dependency manually, and continue only with
`dpkg --configure vaultlink`; do not run `dpkg -i` again over that unpacked
transaction. Any package-database or package/runtime ambiguity remains
fail-closed.

## The indivisible runtime backup

Treat these four files as one security and recovery unit:

- `/opt/vaultlink/vaultlink`
- `/etc/vaultlink/config.toml`
- `/var/lib/vaultlink/data.sqlite`
- `/var/lib/vaultlink/secrets.keyring`

The SQLite database contains encrypted Share tokens and TOTP secrets as well
as hashes of monitoring service tokens, and is
unusable without its matching keyring. The live keyring must remain
`vaultlink:vaultlink`, mode `0600`. Every rollback source must be inside a
canonical, absolute, symlink-free subtree of `/var/lib/vaultlink-backups`;
that root and every directory down to the selected backup must be
`root:root`, mode `0700`. The backup binary must be `root:root`, mode `0700`,
and the configuration, database, and keyring copies must each be `root:root`,
mode `0600`.

Before reading their contents for rollback, the helper records each source's
filesystem identity and hash, copies all four files into a new private
`root:root` mode-`0700` freeze directory beneath the same backup root, and
rechecks the original identities, hashes, and frozen copies. It then operates
only on that frozen set. A source change, link, wrong owner/mode, unsafe parent,
or path outside the backup root fails before live-state mutation. Never copy
only `data.sqlite`, combine files from different backups, or point an older
binary at a database migrated by a newer binary.

A package update has one additional recovery input: the exact previously
installed native package. The updater downloads that package together with
its existing direct signature and the signed global `SHA256SUMS`, verifies and
extracts it, and retains the verified inputs in its root-only transaction
workspace before it allows the package database to change. The updater never
has access to a signing key.

## Signed package updater

The root-owned `/usr/sbin/vaultlink-update` uses the fixed
`https://github.com/alexhaberl/VaultLink/releases` origin and the installed
`/usr/share/vaultlink/minisign.pub`. Configuration cannot override the
repository, URL, channel, public key, distribution, architecture, or version.

Commands:

```sh
sudo vaultlink-update check
sudo vaultlink-update install
sudo vaultlink-update auto
```

An upgrade that changes the proxy transport supplies a root-owned,
`root:vaultlink` mode `0640` candidate in `/etc/vaultlink` through
`install --candidate-config /etc/vaultlink/proxy-next.toml`. The updater checks
the old binary with the live configuration and the signed new binary with the
candidate **before** package installation. Recovery restores the old binary,
configuration, database, keyring and native package together. Automatic
installation with a legacy proxy configuration aborts with migration guidance.
The published 0.7.1 updater cannot take this argument; follow the
[one-time signed migration procedure](PROXY-MIGRATION-071.md) for its first
transition. Keep the external proxy closed until both its transport and the
new application's readiness have been tested.

`check` compares the installed package with the latest stable strict
`vMAJOR.MINOR.PATCH` release without executing downloaded content.
`install` installs only a newer release for the exact package target.
`auto` remains check-only unless the root-owned configuration contains
exactly `auto_install=true`. Even then it updates only a service that was
active before the transaction; a deliberately stopped service is neither
updated nor started.

Before any mutation, `install`:

1. validates root execution, the marker, OS release, architecture, active
   runtime, package candidate, and package database;
2. downloads the new package and the package for the currently installed
   release, their direct `.minisig` files, the global `SHA256SUMS`, and
   `SHA256SUMS.minisig` into a root-only bounded workspace;
3. verifies the global manifest and both direct signatures against the pinned
   key, rejects redirects outside the fixed HTTPS origin, and verifies exact
   asset names and checksums;
4. safely inspects both packages, rejecting links, special files, unexpected
   paths, metadata, architecture, version, package name, helper, or embedded-key
   differences;
5. executes each payload binary's bounded `--version` preflight as the
   unprivileged service user; and
6. proves all dependencies of the new package are already installed.

No distro repository is contacted by the update transaction. Missing new
dependencies stop the update before activation and require the administrator to
install the complete dependency set manually.

`vaultlink-update.service` is a root oneshot with explicit
`TimeoutStartSec=90min` and `TimeoutStopSec=30min`. It deliberately uses
`ProtectSystem=false`: native package managers execute distribution-owned
sysusers, tmpfiles, SELinux, and transaction hooks whose write set cannot be
represented safely by a VaultLink-only `ReadWritePaths` list. The signed
package, exact metadata and payload allowlists, dependency preflight, locks,
and final parity checks form that write boundary. `NoNewPrivileges=true`
remains active. The six capabilities in the unit's bounding set are also its
exact ambient set so they survive the updater, package-manager, and scriptlet
exec chain. Before a candidate runs as `vaultlink`, `runuser` removes all
permitted, effective, and ambient capabilities; booted VM gates inspect
`/proc/self/status` to enforce that invariant. All unrelated namespace, device,
kernel, process, and network hardening remains enabled.

## Transaction and automatic recovery

The updater holds the shared maintenance lock and records whether the service
was active. It creates and verifies the complete four-file backup before
downtime. It then installs the verified package without repository access:

- DEB: `dpkg -i`
- RPM: `rpm --nocontexts -Uvh`
- Arch updater-driven update or authenticated recovery reinstall: `pacman -U`

Fedora's RPM SELinux plugin normally places transaction scriptlets in a
separate execution context. Linux rejects that domain transition when the
calling service has `NoNewPrivileges=true`. For an updater-driven Fedora
transaction only, VaultLink therefore disables RPM's transaction-context
plugin with `--nocontexts`; SELinux itself remains `Enforcing`. This happens
only after Minisign verification and exact allowlist validation of package
metadata, payload paths, dependencies, and every scriptlet. Initial manual RPM
installation still uses the normal SELinux transaction contexts, and the
full-system Fedora gate verifies the updater transaction with
`NoNewPrivileges=1`, no VaultLink-related AVC denial, and final package/runtime
parity.

An initial Arch installation is different: the administrator must execute the
root-owned installer embedded in the already verified package. Direct initial
`pacman -U` is unsupported because Pacman 7 can ignore a failing `.INSTALL`
hook's status while still registering the package. The embedded wrapper runs
the same package-manager command only after a locked preflight and checks all
installation postconditions before reporting success. Subsequent signed
updates already have a valid persistent package marker and are safely driven
through Pacman by `vaultlink-update`.

Normal Arch removal must use the installed, signed
`vaultlink-package-remove.sh` wrapper, and normal reinstall must use
`vaultlink-package-install.sh` extracted from the new, root-staged,
Minisign-verified package. Direct `pacman -R vaultlink` and direct manual
reinstall with `pacman -U` are unsupported. These transactions preserve the
exact presence/absence of `update.conf` and, when present, its inode and
content metadata.

Package maintainer scripts install the new candidate but do not activate it on
an existing installation. The helper extracted from the already verified new
package stages and activates that exact candidate, performs any supported
forward migration, and checks startup, exact-version readiness, SQLite
integrity, ownership, modes, and hashes.

Any package-manager, migration, activation, startup, readiness, or integrity
failure enters recovery. Recovery keeps the service stopped, reinstalls the
already verified old package without repository access, atomically restores the
complete old runtime backup, and starts the service only if it was active
before. It then rechecks SQLite integrity and requires the package database,
package candidate, active binary, and readiness endpoint to report the same old
version.

If that parity cannot be re-established, recovery is terminal: the service
remains stopped, the transaction workspace and backup path are reported, and a
trusted host administrator must recover manually. A failed update is never
reported as success merely because the process returned to an executable
state.

Every application start first runs the root-owned package/runtime guard, which
requires marker, operating system, package database, candidate, and active
binary parity. It blocks a mixed state after an interrupted transaction or
power loss. `StartLimitIntervalSec=1h` and `StartLimitBurst=3` bound repeated
guard failures rather than creating an unbounded restart loop.

## Backup verification without rollback

Verify a protected rollback backup without stopping VaultLink or replacing any
live file:

```sh
sudo /usr/lib/vaultlink/package/deploy/vaultlink-rollback.sh \
  --verify-only /var/lib/vaultlink-backups/<backup-directory>
```

The helper takes the normal maintenance lock, freezes and rechecks the original
four-file backup, verifies its ownership, modes and hashes, and requires the
backup binary to match the currently installed native package candidate. It
then validates the binary/configuration pair, SQLite integrity, and the
database/keyring pair as the `vaultlink` user from a private temporary copy.
Opening that copy authenticates every persisted encrypted secret. The active
service is not stopped and live binary, configuration, database, and keyring
files are never replaced; temporary verification files are removed on exit.

This mode is intended for periodic verification of backups made for the
currently installed package. Verifying a backup from another version remains a
package-bound recovery operation: first obtain and verify its matching native
package on an isolated recovery host or during an authorized restore.

## Manual restore

`vaultlink-rollback.sh` accepts only the canonical protected backup subtree and
exact four-file ownership/mode contract described above, freezes and rechecks
those inputs, and creates an emergency backup of the current state first. It is
a state-recovery primitive, not a package-version switch. To cross a package
version manually:

1. obtain and verify the exact target package, its direct signature, and the
   signed checksum manifest;
2. stop VaultLink and reinstall that package with the native package manager;
3. run the packaged rollback helper against the backup created for that exact
   version; and
4. prove package/candidate/active/readiness parity and SQLite integrity before
   returning the host to service.

Do not use the normal forward-upgrade helper to force a downgrade. A terminal
recovery error warrants preserving the reported workspace and journal before
making further changes.

### Older manual restores and service tokens

An older database may contain the hash of a monitoring token that was revoked
after the backup. A manual restore can therefore make that credential valid
again. Before replacing any database, close external ingress, stop VaultLink,
and keep both traffic and the service stopped throughout the restore. Only
after the older database is in place, with VaultLink still stopped, run:

```sh
sudo -u vaultlink /opt/vaultlink/vaultlink revoke-all-service-tokens \
  --database /var/lib/vaultlink/data.sqlite \
  --all
```

The command atomically writes the `service_tokens_revoked_all` security audit
as actor `local_recovery`, deletes every token, and prints only the count. Do
not restart VaultLink if it fails. After a successful revocation, restart with
external ingress still closed, issue replacement credentials from the
administrator-only service-token page, update every monitoring client, and
reopen ingress only after the old credentials have been rejected. This
procedure is mandatory for an older manual restore. The normal verified
upgrade rollback preserves service tokens and does not invoke this command.

## Secret rotation

Rotate Share-token and TOTP encryption keys with exactly one database source:

```sh
sudo -u vaultlink /opt/vaultlink/vaultlink rotate-secrets \
  --database /var/lib/vaultlink/data.sqlite
```

Alternatively pass `--config /etc/vaultlink/config.toml`. Rotation requires
exclusive access to `secrets.keyring`; stop the service first. The new key is
made durable before ciphertexts are rewritten in an `IMMEDIATE` transaction,
and the previous key is removed only after the database commit.
Service-token hashes do not use the keyring and remain bit-for-bit unchanged by
rotation; existing monitoring tokens continue to work.

## Recovery rules

- Restore only a matching binary/config/database/keyring set from one backup.
- Keep the service stopped while replacing any member of that set.
- Preserve owner and mode and remove stale SQLite WAL sidecars before restart.
- Startup authenticates all persisted Share and TOTP ciphertexts; a missing
  key, wrong key, modified nonce/AAD, or corrupt ciphertext aborts startup.
- `recover-admin --database /var/lib/vaultlink/data.sqlite` loads the adjacent
  keyring automatically.
- After an older manual restore, revoke all service tokens with the service
  stopped, replace them, update clients, and reopen traffic only afterwards.
  Do not apply this rule automatically to a normal verified upgrade rollback.
- Protect packages, backups, and retained recovery workspaces as production
  credentials and remove temporary recovery material only after acceptance.
