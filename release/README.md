# Release signing and immutable package inputs

Lifecycle state and published evidence come exclusively from
[`release-state.json`](release-state.json). Version 0.7.4 is the supported,
immutable release, published on 2026-12-14 from exact commit
`1a70f6fcacc314dc12f6f066281c826260fbfa79`. Its signed tag, 21 public asset
digests, final audit and separately published GHCR multiarch image are recorded
in [`publication-0.7.4.json`](publication-0.7.4.json).
Versions 0.7.3, 0.7.2, 0.7.1, 0.7.0 and 0.6.0 are superseded and unsupported.
Retain their signed native packages and paired state backups for
authenticated rollback.
`development_version` identifies the checkout; `supported_version` changes only
after verification of the newly published immutable release.

The [0.7.5 checklist](../docs/RELEASE-CHECKLIST-0.7.5.md) tracks the
candidate planned for 2027-01-01 UTC. The [preparation review](preparation-0.7.5.md)
and [qualification ledger](qualification-0.7.5.json) record its build inputs
and security review.

## Release gates from 0.7.3

The [0.7.3 checklist](../docs/RELEASE-CHECKLIST-0.7.3.md) defines the first
release after [soak retirement](../docs/SOAK-RUNNER.md). A new candidate
must pass all fourteen hosted commit gates. Validate native, package,
NixOS, Docker and full fuzz runs for the exact main tip. Bind reproducibility
and distro VMs to that package run. Run dry-run, candidate and evidence
preflights in order. Evidence checks the candidate's unsigned checksums and
freshly audits its committed lockfile. The tag compares both preflight sets
and repeats the audit after remote draft verification. Keep main frozen
through verification of the public OCI image.

The [0.7.4 source ledger](qualification-0.7.4.json) preserves its
pre-publication status. The [checklist](../docs/RELEASE-CHECKLIST-0.7.4.md)
links all successful workflows. The [publication receipt](publication-0.7.4.json)
records both fresh audits and the public package and OCI verification.
QUAL-001 and QUAL-006 are accepted retirements, with neither a comparative
performance result nor a multi-day result claimed.

## Historical records

The [0.7.3 checklist](../docs/RELEASE-CHECKLIST-0.7.3.md) and
[publication receipt](publication-0.7.3.json) preserve the release used
for the 0.7.4 upgrade and rollback tests.

The [0.7.2 checklist](../docs/RELEASE-CHECKLIST-0.7.2.md) records completed
qualification and publication. Its [source ledger](qualification-0.7.2.json)
and [finding inventory](qualification-findings-0.7.2.json) retain the frozen
pre-publication state. PERF-001 and QUAL-006 were resolved by binary-bound
72-hour evidence in the effective qualification artifacts, without changing
the candidate commit. The [pre-freeze review](preparation-0.7.2.md) preserves
the reviewed build inputs and image pins.

The [0.7.1 checklist](../docs/RELEASE-CHECKLIST-0.7.1.md),
[`qualification-0.7.1.json`](qualification-0.7.1.json), and independent
[`qualification-findings-0.7.1.json`](qualification-findings-0.7.1.json) track
the frozen pre-publication candidate. Its original `unreleased` label and open
QUAL-006 finding are preserved; the commit-bound evidence preflight and tag
workflow resolved final qualification in their effective-qualification artifacts.
The gate URLs are recorded in `release-state.json`. The maintainer
retired the comparative 19-metric performance test for all releases from 0.7.0
onward on 2026-09-17; QUAL-001 records that accepted decision, with no measured
comparative pass. See the [performance policy](performance/README.md).

The frozen pre-publication review-finding record for 0.7.0 remains in
[`qualification-0.7.0.json`](qualification-0.7.0.json), including its original
`unreleased` label and open soak finding. Final effective qualification was
resolved by the commit-bound evidence gates linked in `release-state.json`;
the candidate ledger is not rewritten after publication. Its required ID/title
inventory is independently fixed in
[`qualification-findings-0.7.0.json`](qualification-findings-0.7.0.json); local
evidence entries must resolve to existing, non-symlink repository paths.

Pure module moves are frozen separately in
[`refactoring-contracts-0.7.0.json`](refactoring-contracts-0.7.0.json). The
checker normalizes only checkout line endings, hashes migration/schema/AAD and
route-contract sources, and hashes each ordered logical source assembled from
its split files. Missing, reordered, symlinked, or edited parts fail CI. Update
that manifest only together with an explicit contract or architecture review;
it is not a generated exception list.

The VaultLink release workflow publishes only the nine native packages declared in
`package-targets.json`. The release workflow must not publish project tar
archives or standalone binaries. GitHub's automatic source archives are
unsupported source material.

Version 0.7.4's NixOS 26.05 support is distributed through the signed tag
and committed `flake.lock`; it does not alter the nine-package, 21-asset
contract. Both `vaultlink/nixos-amd64` and `vaultlink/nixos-arm64` must be
successful for the exact frozen commit in release preflights. Historical 0.7.1 evidence remains unchanged. See
[the NixOS deployment guide](../docs/NIXOS.md).
Version 0.7.4 also publishes a multiarch OCI runtime image to GHCR
after the immutable signed native release succeeds. Its exact frozen commit
must first pass `vaultlink/docker-amd64` and `vaultlink/docker-arm64` in the
same preflights. Its BuildKit image and Syft SBOM scanner
are pinned by digest. The image adds no GitHub release asset.
Keep the exact release commit at the tip of `main` until the follow-on GHCR
publication and unauthenticated amd64/arm64 pull checks succeed.
Operators pin its top-level digest and keep the SQLite database, config and
keyring with the matching image during recovery. The two Docker status contexts
cover standard Docker Engine, a rootless Docker daemon and Kubernetes 1.36 on
native amd64 and arm64; a green container-UID check alone is insufficient.
The status contexts are only selectors. `tools/release-evidence.py docker`
downloads digest-checked, attempt-bound qualification receipts for both
architectures from the same successful run and verifies their commit, workflow,
event, repository, version and binary SHA-256. Release preflights
use that verifier. After a partial workflow retry, an architecture's receipt
must match its latest effective native job's execution window and successful
test/upload steps. The receipt retains its actual producer attempt, which may
precede a publisher-only retry. A newer failed, cancelled or skipped native job
cannot reuse an older success. The status publisher evaluates both architectures
independently and fails the job if either cannot be verified or published.
The publication workflow uses the same pinned BuildKit
engine, hashes each newly pushed child image by digest before creating the
version tag, and hashes each anonymous public pull again. Its final proof joins
the qualification artifact digests, binary hashes, child digests and index
digest. A missing or expired receipt requires full requalification of the
frozen commit. This proves the binary identity and inspected image properties,
not byte-identical OCI images.
See the [standard Docker](../docs/DOCKER.md),
[rootless Docker](../docs/DOCKER-ROOTLESS.md) and
[Kubernetes](../docs/KUBERNETES.md) deployment guides.

## Signing key

Generate the project key once on an offline trusted system:

```sh
minisign -G -p minisign.pub -s vaultlink-release.key
```

Commit only the public key as `release/minisign.pub`. Keep the private key
offline and inject its complete encrypted value only through
`MINISIGN_SECRET_KEY`; store its password in `MINISIGN_PASSWORD`. Never place
the private key in the repository, a builder, guest, staging VM, package,
artifact, or log. Missing or mismatched key material fails closed.

The same protected Environment contains `RELEASE_ADMIN_READ_TOKEN`, a
fine-grained token restricted to this repository with read-only
**Administration** permission. It cannot publish or alter contents; it exists
only because the normal Actions token cannot read the repository-level
Immutable Releases setting. The signing job checks that setting before draft
creation and again immediately before publication. A missing token, inadequate
scope, or disabled policy leaves the verified release as a non-public draft.

The tag-only job uses the protected `release-signing` Environment. The
owner-only `v*` tag ruleset permits only the repository owner to create,
update, or delete release tags. The personal repository intentionally has no
required reviewer because disabling self-review with no second authorized
reviewer would deadlock publication. The workflow independently requires:

- a public repository;
- a signed annotated tag whose strict version matches Cargo and all packages;
- the tag commit to equal current `origin/main`;
- all commit-bound CI, Fuzz, package, reproducibility, VM, load, and audit
  evidence; and
- signing secrets, the read-only release-policy token, and job-scoped
  `contents: write` only in the final protected job.

A tag pushed while any requirement is absent cannot publish. Branch and pull-
request runs remain secret-free and read-only.

## Target and image lock

`release/package-targets.json` is the only target matrix and names all nine
supported packages, native GitHub runner architecture, package architecture,
package format and asset name, immutable builder, and immutable QEMU guest.
For Arch it also binds the `rolling` host identity to one dated source
snapshot selected for the candidate.

The QEMU harness has a separate four-file commit-bound lock under
`deploy/docker`: its multiarch image digest, exact Ubuntu 24.04 base digest,
and the complete installed Debian package inventory for amd64 and arm64.
Every VM refresh and full-system gate compares the running harness marker,
embedded inventory, and live package database with those reviewed files.

Every image reference ends in an OCI `sha256` digest. `UNPROVISIONED`, a
mutable tag, a repository mismatch, an unavailable platform, or an unselected
Arch snapshot stops package and release work before compilation.

The package-builder, QEMU-runner, guest-image and runtime Dockerfiles use one
reviewed `docker.io/docker/dockerfile` patch release pinned to its multiarch
index digest. The supply-chain policy requires that exact first-line directive
in all four recipes, rejects any additional frontend directive, and forbids
`BUILDKIT_SYNTAX` overrides in every workflow. Each protected refresh workflow
is also bound to exactly its reviewed recipe and build-argument allowlist, so a
different `--file`, an extra argument, Bake, or direct `buildctl` cannot bypass
the pinned frontend.

The currently reviewed frontend identity is:

```text
docker.io/docker/dockerfile:1.27.0@sha256:bde3983e9c939224420ddaf6b784cc30e09b035a4dea01f581230c50809f372e
```

That digest is the top-level multi-architecture index, not an amd64 or arm64
child manifest. Verify a proposed replacement with the normal
`docker buildx imagetools inspect docker.io/docker/dockerfile:<patch>` output
and record its displayed top-level `Digest`. Then use `docker buildx
imagetools inspect docker.io/docker/dockerfile:<patch> --raw | jq
'.manifests[].platform'` to confirm both `linux/amd64` and `linux/arm64`.
Cross-check the index digest against the verified
[`docker/dockerfile` publisher and exact tag in Docker Hub](https://hub.docker.com/r/docker/dockerfile/tags?name=1.27.0).
Update the patch version, digest, all four first-line directives, and the
policy constant in one change.

Builder and guest images are source-independent: their Dockerfiles and locked
package inputs do not copy application source, workflows, the target manifest,
or generated release artifacts. They contain a fixed Rust toolchain and the
complete target-specific package/build/test tool closure. Release jobs do not
install mutable distro or Cargo tools.

## Refresh procedure

A full builder-and-VM image refresh is a protected two-pull-request operation:

Before changing the Dockerfile frontend, select an exact stable patch tag and
use normal `docker buildx imagetools inspect` output to verify the displayed
top-level index digest. Inspect the raw manifest list separately to confirm the
`linux/amd64` and `linux/arm64` entries, and cross-check that index on Docker
Hub before updating the four Dockerfile directives and the policy's reviewed
frontend reference atomically. Never substitute a platform-specific child
manifest digest. A real frontend digest change requires fresh builder,
QEMU-runner, and all nine guest-image candidates and invalidates any active
release freeze just like another build dependency change.

1. merge reviewed recipe/manifest changes with image fields still
   `UNPROVISIONED`;
2. manually dispatch the builder and QEMU image refresh workflows from that
   reviewed `main` commit;
3. pass the exact successful QEMU refresh run ID to each of the nine VM-image
   refreshes. The VM workflow accepts that bootstrap input only when GitHub
   reports a successful manual QEMU refresh on `main` at the same commit, and
   it downloads and verifies that run's immutable four-lock artifact. Its
   aggregate lock hash is carried across jobs to reject artifact replacement
   between validation and native provisioning. With input `0`, the workflow
   instead requires the already committed four-file lock;
4. verify native platform, OS identity, Rust version, package closure, guest
   boot, and the reported GHCR child/manifest digests;
5. download the QEMU-runner lock artifact, the builder lock artifact, plus all
   nine `vm-image.tsv` artifacts; review every complete package-closure
   attachment, and combine the nine VM records in manifest order; and
6. derive the final manifest from the builder candidate (never from an
   independently edited JSON file), require that all nine VM records and every
   lock field are complete, then pin that exact output in a separate reviewed
   pull request:

   ```sh
   cat vm-locks/debian13-amd64/vm-image.tsv \
       vm-locks/debian13-arm64/vm-image.tsv \
       vm-locks/ubuntu2404-amd64/vm-image.tsv \
       vm-locks/ubuntu2404-arm64/vm-image.tsv \
       vm-locks/ubuntu2604-amd64/vm-image.tsv \
       vm-locks/ubuntu2604-arm64/vm-image.tsv \
       vm-locks/fedora44-amd64/vm-image.tsv \
       vm-locks/fedora44-arm64/vm-image.tsv \
       vm-locks/archlinux-amd64/vm-image.tsv >all-vm-images.tsv
   for lock in \
       qemu-runner-image.lock \
       qemu-runner-base-image.lock \
       qemu-runner-packages-amd64.lock \
       qemu-runner-packages-arm64.lock; do
       install -m 0644 "qemu-lock/$lock" "deploy/docker/$lock"
   done
   python3 tools/update-package-target-images.py vm all-vm-images.tsv \
       package-targets.final.json \
       --input builder-lock/package-targets.json --require-complete
   install -m 0644 package-targets.final.json release/package-targets.json
   python3 tools/package-targets.py validate
   ```

   The strict final validator accepts neither `UNPROVISIONED` nor a malformed
   QEMU-runner image/base/package locks and enforces one shared multiarch
   builder/base digest for each two-architecture distribution. Partial QEMU
   provisioning is invalid even in bootstrap mode. Stage all four QEMU locks
   and the target manifest together in the same pinning pull request. This
   same-commit run-ID path permits the initial nine guest images to be built
   before that atomic pinning pull request; it never permits an unprovisioned
   harness to run.

Builder and VM image references are independent all-nine atomic lock families:
within either family, all targets use reviewed digests or all targets use
`UNPROVISIONED`. A refresh that changes only the shared Rust stage or native
package-builder recipe invalidates all builder-image references but preserves
the reviewed VM and QEMU locks. After that recipe pull request lands:

1. dispatch `package-builders-refresh.yml` from that exact `main` commit with
   the reviewed distro base digests and the committed Arch snapshot date;
2. review all nine emitted package-closure locks and the generated
   `package-targets.json` artifact;
3. verify that the candidate changes only builder image/base/package evidence,
   then pin that generated file unchanged in a second reviewed pull request;
4. run strict target validation, policy, the full package matrix, package
   reproducibility, and distro-VM gates; and
5. update `VAULTLINK_PACKAGE_SIGNING_IMAGE` to the newly pinned Debian 13 amd64
   builder reference.

During this recipe bootstrap, pull-request package and production Docker jobs
remain unqualified until the separate builder pin PR. Push and manual gates
fail closed. Docker qualification and publication select the Debian builder
from the committed package-target manifest; the local Dockerfile default must
be updated to the new Debian multiarch builder digest in the pin PR.

The old builder digests must never be copied across a Rust-toolchain change,
and builder generation remains restricted to the protected `main` workflow.

Refresh workflows push immutable images and emit proposed pins but never modify
`main`. After pinning, run `make policy-check`, the full package matrix,
package reproducibility, and distro-VM gates.

The secret-free `release-image-refresh` Environment is restricted to `main`.
After the reviewed builder manifest is pinned, set the repository variable
`VAULTLINK_PACKAGE_SIGNING_IMAGE` to the exact Debian 13 amd64
`builder_image` reference; the signing job rejects any mismatch. The refresh
Environment never receives the Minisign key.

## Reproducibility and evidence

Each target compiles inside its own distribution on a native matching CPU
runner. Two empty build roots use the same commit-derived
`SOURCE_DATE_EPOCH`; payload binary, normalized target SBOM, and final package
must be byte-identical. Format-specific lint and the common package allowlist
run independently of the builder. The exact installed package payload also
runs the overlapping CI smoke workload of 50 metadata clients, 20 range
streams, and five upload/readback clients inside that digest-pinned distribution
builder on the matching native GitHub runner. The job first qualifies its
public hosted runner for four available vCPUs and at least 8 GiB of host RAM,
then restricts Docker to logical CPUs 0-3. It restricts the server to CPUs 0-1
and the load generator to CPUs 2-3, keeps server storage separate, and provides
the clients a dedicated hardened 4-GiB tmpfs. Its evidence records the
qualification, placement, exact workload, latency, RSS, and integrity results;
inability to prove the layout fails the gate. That qualified run is
authoritative for smoke-profile p95 `<2 s` for all nine targets, including arm64 on
the managed arm64 runner; it does not claim full-load arm64 performance.
Private ARM hardware is not required for these smoke results. The resource
contract is reproducible, but it does not make arbitrary standard-runner
timing deterministic.

The full-system gate boots the pinned target guest with QEMU on the same
architecture. The guest receives its package over an isolated host channel,
has no unrestricted Internet access, and records kernel/OS identity, package
version, hashes, systemd state, journal, readiness, load result, and SQLite
integrity. Fedora evidence is invalid unless SELinux remains `Enforcing` with
no VaultLink-related AVC denial. Every guest runs the same complete load
workload without lowering concurrency or transfer sizes. The QEMU result is
authoritative for full-system functionality, security, integrity, RSS,
package-manager operations, upgrade, backup, migration, rollback, and SELinux;
its numeric p95 and `<2 s` comparison are diagnostic. The commit-bound
nine-target workflow forces and records TCG for every target without a second
matrix. Its isolated loopback mTLS fixture allows a bounded 180-second TLS
handshake; native package tests retain the 10-second
default. Guest-image refreshes may use KVM on amd64 only after a bounded QMP
probe reports it present and enabled; otherwise they select TCG.

The native 50/20/5 gate enforces strict latency. Full-load QEMU p95 is
diagnostic. No multi-day longevity measurement is claimed from 0.7.3.

The aggregate checks `vaultlink/packages`,
`vaultlink/package-reproducibility`, and `vaultlink/distro-vms` account for
all nine manifest targets. Candidate, evidence, and tag workflows reject a
missing, skipped, stale, or wrong-commit aggregate.

## Asset assembly and publication

The protected signing job accepts exactly:

- nine manifest-named packages;
- nine direct package `.minisig` signatures;
- one deterministic all-target SBOM bundle containing every target SBOM and
  payload hash;
- one global `SHA256SUMS`; and
- `SHA256SUMS.minisig`.

It creates a draft with exactly those 21 project assets, downloads them again
from GitHub into a clean workspace, and verifies count, exact names, hashes,
both signature layers, package metadata/inventory, target identity, embedded
public key, SBOM contents, and payload versions. Only the already verified
draft is then made public; no asset is rebuilt or replaced during publication.

Published native packages from 0.6.0 onward are authenticated rollback inputs.
Repository-level GitHub release immutability is enabled, and the tag workflow
requires the newly published release to report `immutable=true`. Never delete
an entire package release: if an installed version's old package cannot be
downloaded and verified, the updater intentionally refuses the update.
