#!/bin/sh
set -eu

fail() {
    echo "deployment asset check failed: $*" >&2
    exit 1
}

toml_integer() {
    config=$1
    key=$2
    values=$(sed -n "s/^${key} = \([0-9][0-9]*\)$/\1/p" "$config")
    [ "$(printf '%s\n' "$values" | grep -c .)" -eq 1 ] \
        || fail "$config must define $key exactly once as an integer"
    printf '%s\n' "$values"
}

check_sample_limits() {
    config=$1
    expected_upload=$2
    [ "$(toml_integer "$config" max_upload_size)" = "$expected_upload" ] \
        || fail "$config has a non-decimal max_upload_size default"
    [ "$(toml_integer "$config" max_zip_size)" = 1000000000 ] \
        || fail "$config has a non-decimal max_zip_size default"
    [ "$(toml_integer "$config" max_preview_size)" = 1000000 ] \
        || fail "$config has a non-decimal max_preview_size default"
    [ "$(toml_integer "$config" max_media_preview_size)" = 100000000 ] \
        || fail "$config has a non-decimal max_media_preview_size default"
    [ "$(toml_integer "$config" max_public_uploads)" = 28 ] \
        || fail "$config has an unsafe public-upload admission default"
    [ "$(toml_integer "$config" max_uploads_per_share)" = 2 ] \
        || fail "$config has an unsafe per-share upload admission default"
    [ "$(toml_integer "$config" upload_min_bytes_per_second)" = 65536 ] \
        || fail "$config has an unsafe upload progress default"
    [ "$(toml_integer "$config" upload_max_duration_seconds)" = 21600 ] \
        || fail "$config has an unsafe upload duration default"
    [ "$(toml_integer "$config" max_public_streams)" = 96 ] \
        || fail "$config has an unsafe public-stream admission default"
    [ "$(toml_integer "$config" max_streams_per_share)" = 16 ] \
        || fail "$config has an unsafe per-share stream admission default"
    [ "$(toml_integer "$config" stream_min_bytes_per_second)" = 16384 ] \
        || fail "$config has an unsafe stream progress default"
    [ "$(toml_integer "$config" stream_max_duration_seconds)" = 21600 ] \
        || fail "$config has an unsafe stream duration default"
}

check_sample_limits config/development.toml 100000000
for config in \
    config/production-reverse-proxy.toml \
    config/production-standalone-letsencrypt.toml \
    config/production-standalone-tls.toml; do
    check_sample_limits "$config" 1000000000
done

caddy_limits=$(sed -n 's/^[[:space:]]*max_size[[:space:]][[:space:]]*\([^[:space:]][^[:space:]]*\)[[:space:]]*$/\1/p' deploy/Caddyfile)
[ "$caddy_limits" = 1002MB ] \
    || fail "deploy/Caddyfile must reserve multipart overhead above the 1GB payload sample"
caddy_megabytes=${caddy_limits%MB}
caddy_bytes=$((caddy_megabytes * 1000000))
sample_payload=$(toml_integer config/production-reverse-proxy.toml max_upload_size)
multipart_reserve=1048576
[ "$caddy_bytes" -gt $((sample_payload + multipart_reserve)) ] \
    || fail "deploy/Caddyfile request-body cap must exceed payload plus the 1MiB multipart reserve"

for removed_asset in \
    deploy/vaultlink-staging-deploy.sh \
    deploy/vaultlink-cert-deploy.sh \
    deploy/vaultlink-cert-renew.service \
    deploy/vaultlink-cert-renew.timer; do
    [ ! -e "$removed_asset" ] || fail "$removed_asset is a removed legacy component"
done

for update_asset in \
    deploy/vaultlink-update.sh \
    deploy/vaultlink-update.conf.example \
    deploy/vaultlink-update.service \
    deploy/vaultlink-update.timer \
    deploy/docker/update-safety-test.sh; do
    [ -f "$update_asset" ] || fail "$update_asset is missing"
done
[ "$(sed -n 's/^auto_install=//p' deploy/vaultlink-update.conf.example)" = false ] \
    || fail "automatic release installation must be opt-in"
if ! grep -F -q '(docs/INSTALLATION.md#native-package-deployment)' README.md; then
    fail "README must link to the native package installation guide"
fi
if ! grep -F -q "if sudo test ! -e /etc/vaultlink/update.conf && \\" docs/INSTALLATION.md \
    || ! grep -F -q 'sudo test ! -L /etc/vaultlink/update.conf; then' docs/INSTALLATION.md \
    || ! grep -F -q "sudo install -o root -g root -m 0644 \\" docs/INSTALLATION.md \
    || ! grep -F -q '/usr/share/vaultlink/update.conf.example /etc/vaultlink/update.conf' docs/INSTALLATION.md \
    || ! grep -F -q 'sudoedit /etc/vaultlink/update.conf' docs/INSTALLATION.md; then
    fail "installation guide must bootstrap updater configuration from the packaged example without overwriting files or symlinks"
fi
if ! grep -F -q "Open \`http://127.0.0.1:8090/#token=...\` locally." docs/INSTALLATION.md \
    || grep -F -q '?token=' README.md docs/INSTALLATION.md \
    || ! grep -F -q 'http://127.0.0.1:{port}/#token={token}' src/setup/routes.rs \
    || ! grep -F -q "new URLSearchParams(location.hash.slice(1))" assets/web/setup.js; then
    fail "installation guide and setup implementation must pass the one-time setup token in the URL fragment, never the query string"
fi
grep -F -x -q 'repository=alexhaberl/VaultLink' deploy/vaultlink-update.sh \
    || fail "the updater repository must be fixed"
grep -F -x -q 'public_key=/usr/share/vaultlink/minisign.pub' deploy/vaultlink-update.sh \
    || fail "the updater trust key path must be fixed"
grep -F -q "minisign -V -q -p \"\$public_key\"" deploy/vaultlink-update.sh \
    || fail "the updater must verify release assets with the pinned Minisign key"
grep -F -x -q 'ExecStart=/usr/sbin/vaultlink-update auto' deploy/vaultlink-update.service \
    || fail "the update service must use the configured automatic mode"
grep -F -x -q 'ExecStartPre=+/usr/lib/vaultlink/package/deploy/vaultlink-runtime-guard.sh --start-update-control' \
    deploy/vaultlink.service \
    || fail "VaultLink service must enforce package/runtime parity before every start"
[ "$(grep -F -c 'ExecStartPre=' deploy/vaultlink.service)" -eq 1 ] \
    || fail "VaultLink service must define exactly one reviewed ExecStartPre guard"
grep -F -x -q 'StartLimitIntervalSec=1h' deploy/vaultlink.service \
    || fail "VaultLink service must bound repeated parity-guard start failures"
grep -F -x -q 'StartLimitBurst=3' deploy/vaultlink.service \
    || fail "VaultLink service must cap parity-guard restart attempts"
grep -F -x -q 'TimeoutStopSec=45s' deploy/vaultlink.service \
    || fail "VaultLink service must leave a ten-second margin above the 35-second application shutdown budget"
for compose in deploy/docker/compose.yaml deploy/docker/compose.rootless.yaml; do
    grep -Fxq '    stop_grace_period: 45s' "$compose" \
        || fail "$compose must keep the same 45-second shutdown budget as systemd"
done
grep -Fxq '      terminationGracePeriodSeconds: 45' deploy/kubernetes/vaultlink.yaml \
    || fail "Kubernetes must keep the same 45-second shutdown budget as systemd"
grep -F -x -q 'const MAX_BLOCKING_THREADS: usize = 64;' src/server/acceptor.rs \
    || fail "the Tokio runtime must cap blocking workers at 64"
grep -F -q '.max_blocking_threads(MAX_BLOCKING_THREADS)' src/server/runtime.rs \
    || fail "the Tokio runtime builder must apply its blocking-worker cap"
grep -F -x -q 'const SERVER_DRAIN_TIMEOUT: Duration = Duration::from_secs(25);' src/server/acceptor.rs \
    || fail "the HTTP connection drain must retain its 25-second deadline"
grep -F -x -q 'const CLEANUP_JOIN_TIMEOUT: Duration = Duration::from_secs(10);' src/server/acceptor.rs \
    || fail "the cleanup worker join must have a ten-second deadline"
grep -F -x -q 'TimeoutStartSec=90min' deploy/vaultlink-update.service \
    || fail "the update service must allow a bounded full package transaction"
grep -F -x -q 'TimeoutStopSec=30min' deploy/vaultlink-update.service \
    || fail "the update service must allow bounded fail-closed recovery on stop"
grep -F -x -q 'ProtectSystem=false' deploy/vaultlink-update.service \
    || fail "the package-manager update service must permit distribution transaction hooks"
update_capabilities='CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_SETGID CAP_SETUID'
if [ "$(grep -c '^NoNewPrivileges=' deploy/vaultlink-update.service)" -ne 1 ] \
    || ! grep -F -x -q 'NoNewPrivileges=true' deploy/vaultlink-update.service; then
    fail "the update service must set no-new-privileges exactly once"
fi
if [ "$(grep -c '^CapabilityBoundingSet=' deploy/vaultlink-update.service)" -ne 1 ] \
    || ! grep -F -x -q "CapabilityBoundingSet=$update_capabilities" \
        deploy/vaultlink-update.service; then
    fail "the update service must expose only the reviewed transaction capabilities"
fi
if [ "$(grep -c '^AmbientCapabilities=' deploy/vaultlink-update.service)" -ne 1 ] \
    || ! grep -F -x -q "AmbientCapabilities=$update_capabilities" \
        deploy/vaultlink-update.service; then
    fail "the update service must preserve exactly its bounded capabilities across package execs"
fi
if grep -q '^SecureBits=' deploy/vaultlink-update.service \
    || grep -F -x -q 'NoNewPrivileges=false' deploy/vaultlink-update.service; then
    fail "the update service must not weaken its credential boundary"
fi
if grep -F -q 'ReadWritePaths=' deploy/vaultlink-update.service; then
    fail "the package-manager update service must not claim a brittle filesystem allowlist"
fi
grep -F -x -q 'Persistent=true' deploy/vaultlink-update.timer \
    || fail "the signed update timer must retain missed checks"

helper=tools/prepare-load-fixture.sh
grep -F -q '/usr/bin/env -i' "$helper" \
    || fail "load fixture root phase must clear the caller environment"
grep -F -q '/usr/sbin/runuser -u vaultlink' "$helper" \
    || fail "load fixture root phase must re-exec as vaultlink"
grep -F -q '/usr/bin/mv -T -n --' "$helper" \
    || fail "load fixture publish must be atomic and collision-safe"
if grep -E -q '(^|[[:space:]/])(chown|install)([[:space:]]|$)' "$helper"; then
    fail "load fixture must not use privileged ownership-changing helpers"
fi

# The container gate has a real vaultlink account and root privileges, so it
# also exercises UID transitions and deterministic symlink interleavings. A
# developer-side policy check remains useful on systems without either.
if [ "$(id -u)" -eq 0 ] && id vaultlink >/dev/null 2>&1 \
    && command -v strace >/dev/null 2>&1; then
    sh deploy/docker/load-fixture-smoke.sh
fi

echo "Deployment asset checks passed"
