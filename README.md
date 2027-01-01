# VaultLink

VaultLink shares files from an existing Linux storage mount through download and
upload links. Manage files in the web interface and let recipients open their
links in a browser. Storage can be local or an existing SMB share.

Status: The currently supported release is `v0.7.5`.
See the [changelog](CHANGELOG.md) and [release status](release/release-state.json).
Published on **2027-01-01** after native, package, VM, NixOS, Docker and fuzz
qualification. Versions 0.7.4, 0.7.3, 0.7.2, 0.7.1, 0.7.0 and 0.6.0 are superseded and unsupported.

**Upgrade to 0.7.5** for graceful proxy shutdown and safer CIFS setup.
Use the updated Compose or Kubernetes manifests to allow 45 seconds for shutdown.
Existing passkeys and database schema 12 remain compatible. Follow the
[backup and upgrade guide](docs/UPGRADE-ROLLBACK.md).

## Screenshots

| File browser | Share management |
| --- | --- |
| [![VaultLink file browser with sample folders, search, upload, and sharing actions](docs/screenshots/file-browser.jpg)](docs/screenshots/file-browser.jpg) | [![VaultLink share management with download and upload links and transfer limits](docs/screenshots/share-management.jpg)](docs/screenshots/share-management.jpg) |
| Browse and organize files, upload content, and create shares. | Review active links, permissions, transfer counts, and upload limits. |

| Public download page | File preview |
| --- | --- |
| [![Public VaultLink share with file previews, individual downloads, and a ZIP download](docs/screenshots/public-download.jpg)](docs/screenshots/public-download.jpg) | [![VaultLink text preview of a sample project overview](docs/screenshots/file-preview.jpg)](docs/screenshots/file-preview.jpg) |
| Recipients can browse shared files and download a folder as ZIP. | Read supported files in the browser before downloading. |

## Features

- Browse, search, upload, and organize files from the administrator interface.
- Create download-only, upload-only, or combined links, with optional passwords,
  expiration dates, transfer limits, and upload quotas.
- Let recipients download individual files or folders as ZIP and preview
  supported text, images, and PDFs. Upload-only links keep existing files hidden.
- Protect administrator access with TOTP or WebAuthn/FIDO2 security keys and
  record activity in an audit log.
- Use the English or German interface, with HTTPS through a reverse proxy or
  built-in TLS, including Let's Encrypt.

These features, monitoring endpoints, service tokens, and GUI update controls
are available in the supported 0.7.5 release.

## Installation

VaultLink runs on Linux. Recipients use a browser on Windows, macOS, or Linux;
SMB clients are only needed for optional direct access to an external SMB share.

| Supported operating system / deployment | Architectures | Installation guide |
| --- | --- | --- |
| Debian 13 | amd64, arm64 | [DEB](docs/INSTALLATION.md#native-package-deployment) |
| Ubuntu 24.04 / 26.04 LTS | amd64, arm64 | [DEB](docs/INSTALLATION.md#native-package-deployment) |
| Fedora 44 | x86_64, aarch64 | [RPM](docs/INSTALLATION.md#native-package-deployment) |
| Arch Linux, 2026-08-25 snapshot | x86_64 | [`.pkg.tar.zst`](docs/INSTALLATION.md#native-package-deployment) |
| NixOS 26.05 | x86_64, aarch64 | [Signed-tag repository flake](docs/NIXOS.md) |
| Docker Engine on Linux | amd64, arm64 | [GHCR image and Compose](docs/DOCKER.md) |
| Rootless Docker Engine on Linux | amd64, arm64 | [GHCR image and rootless Compose](docs/DOCKER-ROOTLESS.md) |
| Kubernetes 1.36 on Linux | amd64, arm64 | [GHCR image and Kubernetes manifests](docs/KUBERNETES.md) |

The following steps install native DEB, RPM or Arch packages. For NixOS and
container deployments, follow the corresponding guide in the table.

1. The matching packages are recorded in the
   [published 0.7.5 release](https://github.com/alexhaberl/VaultLink/releases/tag/v0.7.5).
2. Follow the [verification and installation instructions](docs/INSTALLATION.md#native-package-deployment)
   to verify both the signature and signed checksum before installing.
3. Prepare the [storage mount and HTTPS configuration](docs/CONFIGURATION.md).
   Production requires a validated mount and private service-owned directories;
   keep SQLite on a supported local filesystem.
4. Complete [browser setup through an SSH tunnel](docs/INSTALLATION.md#initial-browser-setup-through-an-ssh-tunnel),
   save the initial TOTP secret, and start the service.

The package leaves the service and automatic updates disabled until configured.
Only the listed OS versions, deployments and architectures are supported.
GitHub source archives are not installation packages. The withdrawn 0.5.0 archive has no
supported in-place upgrade path; see the [release history](CHANGELOG.md).

For a local development preview, follow the [container setup guide](docs/CONTAINER-SETUP.md).
Its smoke image includes build tools and is intended for development and testing.
VaultLink 0.7.5 also supports [Docker Engine](docs/DOCKER.md),
[rootless Docker](docs/DOCKER-ROOTLESS.md) and
[Kubernetes](docs/KUBERNETES.md) deployments using one GHCR image for Linux
amd64 and arm64. Docker Desktop on Windows remains
a development preview. Pin the published GHCR index digest recorded in
[the publication receipt](release/publication-0.7.5.json).

The signed 0.7.5 tag includes a [NixOS 26.05 deployment guide](docs/NIXOS.md)
and repository flake for amd64 and arm64, qualified by native build and VM gates.

## Configuration and operation

Use the configuration examples from your installed release. The
[configuration guide](docs/CONFIGURATION.md) covers reverse proxies, standalone
TLS, Let's Encrypt, local storage, and shared SMB access. The `[admission]`
configuration section requires 0.7.0.

- Run one VaultLink instance per storage root; overlapping active instances are unsupported.
- Use HTTPS in production. Keep the setup interface on loopback and access it through SSH.
- Back up the matching configuration, SQLite database, and `secrets.keyring`
  together with the runtime. See [updates and rollback](docs/UPGRADE-ROLLBACK.md).
- See [administrator recovery](docs/INSTALLATION.md#local-administrator-recovery)
  if you lose access, and the [security policy](SECURITY.md) for operating requirements
  and private vulnerability reporting.

## API and monitoring

The [JSON API](docs/API.md) uses `/api/v2` with administrator sessions, MFA, and
CSRF protection. Health probes are unauthenticated:

| Endpoint | Purpose |
| --- | --- |
| `/api/v2/health/live` | Process liveness |
| `/api/v2/health/ready` | Database and storage readiness; HTTP 503 when unavailable |

**Since 0.7.0:** [read-only monitoring](docs/MONITORING-API.md) adds instance
and Share summaries plus service tokens restricted to `monitoring:read`.
These endpoints and tokens are unavailable in 0.6.0. The 0.7.0 Share search also
requires at least three characters for a nonempty query; see the [API reference](docs/API.md#json-api-routes).

## Linux development

These commands build the checked-out development branch:

```sh
sudo apt update && sudo apt install -y build-essential coreutils curl libssl-dev pkg-config sqlite3 util-linux
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
make dev-setup
cargo run -- init-admin --config config/development.toml --username admin
make run
```

`make sample-data` creates `dev/mount` and `dev/data`. With Docker available, `make docker-smoke` builds the digest-pinned Debian-13/Rust image and runs setup, API, load-fixture, upgrade, and rollback tests without external container networking. Individual Docker targets remain available. The [container setup entrypoint](docs/CONTAINER-SETUP.md) exposes a temporary bootstrap proxy and then serves production mTLS directly. `make policy-check` validates project supply-chain rules.

## Documentation

| Guide | Contents |
| --- | --- |
| [Installation](docs/INSTALLATION.md) | Signed package installation, initial setup, updates, and administrator recovery |
| [Configuration](docs/CONFIGURATION.md) | Storage layouts, SMB permissions, HTTPS, and configuration examples |
| [API reference](docs/API.md) | Browser routes, JSON endpoints, authentication, and search parameters |
| [Monitoring API](docs/MONITORING-API.md) | Monitoring resources, service tokens, and token recovery |
| [Architecture and internals](docs/INTERNALS.md) | Security mechanisms, project layout, persistence, and schema migrations |
| [Updates and rollback](docs/UPGRADE-ROLLBACK.md) | Package-bound updates, backups, and recovery |
| [Package contract](docs/PACKAGING.md) | Package contents, target matrix, and build/release requirements |
| [NixOS deployment](docs/NIXOS.md) | Flake installation, local/SMB storage, updates and recovery |
| [Docker Engine deployment](docs/DOCKER.md) | GHCR image, Compose, Linux storage, updates and recovery |
| [Rootless Docker deployment](docs/DOCKER-ROOTLESS.md) | Unprivileged daemon, local volumes and recovery |
| [Kubernetes deployment](docs/KUBERNETES.md) | Single pod, local persistent volumes, probes and recovery |
| [Threat model](THREAT_MODEL.md) | Trust boundaries, security invariants, and accepted risks |

The API, internals and configuration references describe 0.7.5. Use the
configuration examples included in its signed package. The deployment
guides above include the image digest verified after publication. For
older installations, consult the matching tagged documentation and the
[upgrade guide](docs/UPGRADE-ROLLBACK.md).

The supported 0.7.5 release uses database schema 12. The superseded 0.6.0 release
used schema 6. See [data and persistence](docs/INTERNALS.md#data-and-persistence)
for migration details. Release evidence is linked from
[release/release-state.json](release/release-state.json), including the supported
release checklist and the frozen candidate qualification ledger.

## Troubleshooting

If the PDF viewer opens but stays blank, follow the
[PDF preview checks](docs/UPGRADE-ROLLBACK.md#verify-the-pdf-fix-after-updating-from-073).

- Startup refused: verify config mode, HTTPS URL, loopback/trusted proxies, PEM/ACME settings, and the storage mount identity.
- Built-in ACME fails: DNS must point to the server, VaultLink must terminate port 443 itself, and Nginx/Caddy must not be in front.
- File request returns 403: path validation or the symlink boundary rejected it.
- Upload returns 409: no-overwrite is the default. Without external writers, replacement must be enabled per link and confirmed per upload; co-writer mode keeps it disabled unless its explicit risk opt-in is set.
- SMB startup refused: verify source/type/options in `/proc/self/mountinfo`, the pre-existing `.vaultlink-internal` layout, mode `0700`, server ACL, and local SQLite filesystem.
- TLS remains old after renewal: inspect `systemctl status vaultlink`, PEM permissions, and the journal.

## License

MIT. See [LICENSE](LICENSE).
