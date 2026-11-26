#!/usr/bin/env bash
# Exercise the signed production installer only in an explicitly selected disposable Debian VM.
set -Eeuo pipefail

: "${HOMEKHELPER_RUN_VERIFIED_INSTALL_VM_E2E:?set to 1 to run the signed installer VM test}"
[[ $HOMEKHELPER_RUN_VERIFIED_INSTALL_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_VERIFIED_INSTALL_VM_E2E must be 1' >&2
    exit 2
}
: "${HOMEKHELPER_VM_ROOT:?set the root of a disposable Debian 13 VM}"
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set a freshly built signed candidate artifact directory}"

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@$ssh_host}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
# The disposable guest mounts /tmp as a small tmpfs. A signed candidate plus the broken and
# upgrade fixtures can exceed that limit, so stage the large test archives on guest /var/tmp.
readonly remote_root="/var/tmp/homekhelper-verified-install-e2e-$RANDOM-$$"
readonly temporary_root=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-verified-install-e2e.XXXXXXXX")
readonly version="0.0.0-e2e.$(date -u +%Y%m%d%H%M%S)"
readonly upgrade_version="$version.upgrade"
readonly package_name="homekhelper-$version-linux-x86_64"
readonly package_root="$temporary_root/stage/$package_name"
component_worker_enabled=0

fail() { printf 'verified installer VM E2E: %s\n' "$1" >&2; exit 1; }
cpu2() { nice -n 19 taskset -c 2 "$@"; }
ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}
cleanup() {
    rm -rf -- "$temporary_root"
    ssh_vm "rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
}
[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] \
    || { rm -rf -- "$temporary_root"; fail 'this test permits SSH only through the VM loopback forward'; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
[[ -r $ssh_key && -r $known_hosts ]] || fail 'the selected disposable VM credentials are missing'
ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13' \
    || fail 'refusing installation unless the loopback SSH target is a Debian 13 QEMU guest'
ssh_vm true || fail 'the selected disposable Debian VM is not reachable over its loopback SSH forward'
[[ $(uname -m) == x86_64 ]] || fail 'this focused VM gate currently packages only Linux x86_64 artifacts'

# Verify then stage exactly the candidate produced for this acceptance run. This prevents a VM
# check from quietly using an older target/debug directory or live packaging files that differ
# from the signed candidate.
cpu2 "$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"
readonly candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest")
[[ $candidate_commit == "$(git -C "$source_root" rev-parse HEAD)" ]] \
    || fail 'candidate commit differs from the current source checkout'
mkdir -- "$temporary_root/candidate"
tar --list --file "$candidate_directory/candidate-artifact.tar" \
    > "$temporary_root/candidate-members.list"
tar --list --verbose --file "$candidate_directory/candidate-artifact.tar" \
    > "$temporary_root/candidate-types.list"
declare -A candidate_members=()
while IFS= read -r member; do
    member=${member%/}
    [[ $member =~ ^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$ ]] \
        || fail 'candidate archive contains an unsafe path'
    case "$member" in
        LICENSE|packaging|packaging/*|target|target/debug|target/debug/*|target/release|target/release/homekhelperd|web|web/*) ;;
        *) fail "candidate archive contains an unexpected path: $member" ;;
    esac
    IFS=/ read -r -a member_components <<< "$member"
    for component in "${member_components[@]}"; do
        [[ $component != . && $component != .. ]] || fail 'candidate archive path escapes its root'
    done
    [[ -z ${candidate_members[$member]+x} ]] || fail "candidate archive duplicates a path: $member"
    candidate_members[$member]=1
done < "$temporary_root/candidate-members.list"
while IFS= read -r listing; do
    [[ ${listing:0:1} == - || ${listing:0:1} == d ]] \
        || fail 'candidate archive may contain only files and directories'
done < "$temporary_root/candidate-types.list"
rm -- "$temporary_root/candidate-members.list" "$temporary_root/candidate-types.list"
tar --extract --file "$candidate_directory/candidate-artifact.tar" \
    --directory "$temporary_root/candidate" --no-same-owner --no-same-permissions
readonly candidate_root="$temporary_root/candidate"
readonly artifact_directory="$candidate_root/target/debug"
readonly candidate_packaging="$candidate_root/packaging"
readonly release_attester="$candidate_packaging/homekhelper-release-attest.sh"
[[ -f $candidate_root/LICENSE && -f $release_attester && -x $release_attester ]] \
    || fail 'signed candidate omits the license or release attester'
for relative_path in packaging/install-debian.sh packaging/install-fedora.sh \
    packaging/install-verified-debian.sh packaging/install-from-url.sh \
    packaging/release-inputs.sh packaging/recover-debian-install.sh \
    packaging/verify-release.sh packaging/installer-health.sh packaging/README.md; do
    cmp --silent -- "$source_root/$relative_path" "$candidate_root/$relative_path" \
        || fail "candidate packaging differs from the current worktree: $relative_path"
done
for unit_file in "$source_root"/packaging/systemd/*; do
    [[ -f $unit_file && ! -L $unit_file ]] || continue
    unit_name=${unit_file##*/}
    if [[ $unit_name == *homekhelper-wasm-component-worker* \
        && ! -f $artifact_directory/homekhelper-wasm-component-worker ]]; then
        continue
    fi
    cmp --silent -- "$unit_file" "$candidate_packaging/systemd/$unit_name" \
        || fail "candidate systemd unit differs from the current worktree: $unit_name"
done
cmp --silent -- "$source_root/tools/release_attest.sh" \
    "$candidate_packaging/homekhelper-release-attest.sh" \
    || fail 'candidate release attester differs from the current worktree'
cmp --silent -- "$source_root/tools/installed_diagnostics.sh" \
    "$candidate_packaging/homekhelper-diagnostics.sh" \
    || fail 'candidate diagnostic differs from the current worktree'
cmp --silent -- "$source_root/tools/reproducible_archive.sh" \
    "$candidate_packaging/homekhelper-reproducible-archive.sh" \
    || fail 'candidate archive packager differs from the current worktree'
cmp --silent -- "$source_root/LICENSE" "$candidate_root/LICENSE" \
    || fail 'candidate license differs from the current worktree'

mkdir -p -- "$package_root/artifacts" "$package_root/packaging/systemd"
cp -- "$candidate_root/LICENSE" "$package_root/"
cp -- "$candidate_packaging/install-debian.sh" \
    "$candidate_packaging/install-fedora.sh" \
    "$candidate_packaging/install-verified-debian.sh" \
    "$candidate_packaging/install-from-url.sh" \
    "$candidate_packaging/release-inputs.sh" \
    "$candidate_packaging/recover-debian-install.sh" \
    "$candidate_packaging/verify-release.sh" \
    "$candidate_packaging/installer-health.sh" \
    "$candidate_packaging/README.md" \
    "$candidate_packaging/homekhelper-release-attest.sh" \
    "$candidate_packaging/homekhelper-diagnostics.sh" \
    "$candidate_packaging/homekhelper-reproducible-archive.sh" "$package_root/packaging/"
for unit_file in "$candidate_packaging"/systemd/*; do
    [[ -f $unit_file && ! -L $unit_file ]] || continue
    if [[ $unit_file == *homekhelper-wasm-component-worker* \
        && ! -f $artifact_directory/homekhelper-wasm-component-worker ]]; then
        continue
    fi
    cp -- "$unit_file" "$package_root/packaging/systemd/"
done
binaries=(homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec)
if [[ -e $artifact_directory/homekhelper-wasm-component-worker \
    || -L $artifact_directory/homekhelper-wasm-component-worker ]]; then
    [[ -f $artifact_directory/homekhelper-wasm-component-worker \
        && ! -L $artifact_directory/homekhelper-wasm-component-worker \
        && -x $artifact_directory/homekhelper-wasm-component-worker ]] \
        || fail 'optional component worker artifact is unsafe'
    component_worker_enabled=1
    binaries+=(homekhelper-wasm-component-worker)
fi
for binary in "${binaries[@]}"; do
    candidate="$artifact_directory/$binary"
    if [[ $binary == homekhelperd ]]; then
        candidate="$candidate_root/target/release/homekhelperd"
    fi
    [[ -f $candidate && ! -L $candidate && -x $candidate ]] \
        || fail "missing executable in artifact directory: $binary"
    install -m 0755 -- "$candidate" "$package_root/artifacts/$binary"
done
(
    cd -- "$package_root"
    cpu2 sha256sum artifacts/* > ARTIFACTS.sha256
)
readonly source_commit=$candidate_commit
{
    printf 'format homekhelper-release-package-v1\n'
    printf 'version %s\ntarget linux-x86_64\ncommit %s\ntag v%s' \
        "$version" "$source_commit" "$version"
} > "$package_root/RELEASE-METADATA.txt"
cpu2 "$candidate_packaging/homekhelper-reproducible-archive.sh" \
    "$temporary_root/stage" "$temporary_root/release.tar" "$package_name"

# Build a second, validly signed release whose daemon cannot start. The VM test confirms the
# installer restores the previous binaries, unit files, enablement and running health state.
mkdir -- "$temporary_root/broken-stage"
cp -a -- "$package_root" "$temporary_root/broken-stage/$package_name"
cat > "$temporary_root/broken-stage/$package_name/artifacts/homekhelperd" <<'BROKEN_DAEMON'
#!/bin/sh
exit 42
BROKEN_DAEMON
chmod 0755 "$temporary_root/broken-stage/$package_name/artifacts/homekhelperd"
(
    cd -- "$temporary_root/broken-stage/$package_name"
    cpu2 sha256sum artifacts/* > ARTIFACTS.sha256
)
cpu2 "$candidate_packaging/homekhelper-reproducible-archive.sh" \
    "$temporary_root/broken-stage" "$temporary_root/broken-release.tar" "$package_name"

# A second signed package exercises a successful versioned upgrade from the exact same verified
# candidate payload. Only release metadata changes; every installed binary and unit remains
# byte-for-byte bound to the candidate inventory.
readonly upgrade_package_name="homekhelper-$upgrade_version-linux-x86_64"
readonly upgrade_stage="$temporary_root/upgrade-stage"
mkdir -- "$upgrade_stage"
cp -al -- "$package_root" "$upgrade_stage/$upgrade_package_name"
{
    printf 'format homekhelper-release-package-v1\n'
    printf 'version %s\ntarget linux-x86_64\ncommit %s\ntag v%s' \
        "$upgrade_version" "$source_commit" "$upgrade_version"
} > "$upgrade_stage/RELEASE-METADATA.txt"
mv -fT -- "$upgrade_stage/RELEASE-METADATA.txt" \
    "$upgrade_stage/$upgrade_package_name/RELEASE-METADATA.txt"
cmp --silent -- "$package_root/ARTIFACTS.sha256" \
    "$upgrade_stage/$upgrade_package_name/ARTIFACTS.sha256"
cpu2 "$candidate_packaging/homekhelper-reproducible-archive.sh" \
    "$upgrade_stage" "$temporary_root/upgrade-release.tar" "$upgrade_package_name"

cpu2 openssl genpkey -algorithm ED25519 -out "$temporary_root/operator-test-key.pem"
chmod 0600 "$temporary_root/operator-test-key.pem"
cpu2 openssl pkey -in "$temporary_root/operator-test-key.pem" -pubout \
    -out "$temporary_root/operator-test-key.pub.pem"
"$release_attester" sign \
    "$temporary_root/release.tar" "$temporary_root/release.manifest" \
    "$temporary_root/release.sig" "$temporary_root/operator-test-key.pem" \
    e2e-test "$version" linux-x86_64 "$source_commit"
"$release_attester" sign \
    "$temporary_root/broken-release.tar" "$temporary_root/broken-release.manifest" \
    "$temporary_root/broken-release.sig" "$temporary_root/operator-test-key.pem" \
    e2e-test "$version" linux-x86_64 "$source_commit"
"$release_attester" sign \
    "$temporary_root/upgrade-release.tar" "$temporary_root/upgrade-release.manifest" \
    "$temporary_root/upgrade-release.sig" "$temporary_root/operator-test-key.pem" \
    e2e-test "$upgrade_version" linux-x86_64 "$source_commit"

ssh_vm "install --directory --mode 0700 '$remote_root/bootstrap' '$remote_root/input'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$temporary_root/release.tar" "$temporary_root/release.manifest" \
    "$temporary_root/release.sig" "$temporary_root/broken-release.tar" \
    "$temporary_root/broken-release.manifest" "$temporary_root/broken-release.sig" \
    "$temporary_root/upgrade-release.tar" "$temporary_root/upgrade-release.manifest" \
    "$temporary_root/upgrade-release.sig" \
    "$temporary_root/operator-test-key.pub.pem" \
    "$ssh_target:$remote_root/input/"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$candidate_packaging/install-verified-debian.sh" \
    "$candidate_packaging/release-inputs.sh" \
    "$candidate_packaging/verify-release.sh" \
    "$ssh_target:$remote_root/bootstrap/"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$release_attester" "$ssh_target:$remote_root/bootstrap/release_attest.sh"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$release_attester" \
    "$ssh_target:$remote_root/bootstrap/homekhelper-release-attest.sh"

ssh_vm "bash -s -- '$remote_root' '$version' '$component_worker_enabled' '$upgrade_version'" <<'REMOTE'
set -Eeuo pipefail
readonly root=$1
readonly version=$2
readonly component_worker_enabled=$3
readonly upgrade_version=$4
readonly input="$root/input"
readonly bootstrap="$root/bootstrap"
readonly package_name="homekhelper-$version-linux-x86_64"
readonly trust="$root/trust"
readonly wrapper="$bootstrap/install-verified-debian.sh"
tar --extract --to-stdout --file "$input/release.tar" \
    "$package_name/packaging/homekhelper-diagnostics.sh" > "$root/diagnostics.sh"
chmod 0755 "$root/diagnostics.sh"
binaries=(homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec)
if [[ $component_worker_enabled == 1 ]]; then
    binaries+=(homekhelper-wasm-component-worker)
fi

wait_for_health() {
    local response
    for attempt in {1..30}; do
        if response=$(curl --silent --show-error --fail --connect-timeout 1 --max-time 2 \
            http://127.0.0.1:9080/api/v1/health 2>/dev/null) \
            && grep --fixed-strings --quiet '"status":"ok"' <<<"$response"; then
            printf '%s\n' "$response"
            return 0
        fi
        sleep 1
    done
    systemctl --no-pager --full status homekhelperd.service >&2 || true
    journalctl --no-pager -u homekhelperd.service -n 80 >&2 || true
    return 1
}

install --directory --owner root --group root --mode 0755 "$trust"
chmod 0755 "$bootstrap/install-verified-debian.sh" "$bootstrap/verify-release.sh" \
    "$bootstrap/release_attest.sh" "$bootstrap/homekhelper-release-attest.sh"
if [[ -e /var/lib/homekhelper-generations/current || -L /var/lib/homekhelper-generations/current ]]; then
    printf '%s\n' 'signed installer E2E requires no active generation so the packaged daemon is the service fallback' >&2
    exit 1
fi
command -v setfacl >/dev/null \
    || { printf '%s\n' 'preinstall Debian acl in the disposable guest; this test never configures package repositories'; exit 1; }
command -v curl >/dev/null || { printf '%s\n' 'curl is required for the health assertion' >&2; exit 1; }
"$bootstrap/release_attest.sh" trust-add "$input/operator-test-key.pub.pem" e2e-test "$trust" \
    "$("$bootstrap/release_attest.sh" fingerprint "$input/operator-test-key.pub.pem")"
"$wrapper" --archive "$input/release.tar" --manifest "$input/release.manifest" \
    --signature "$input/release.sig" --trust-directory "$trust" --enable \
    --allow-unsupported-filesystem

systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
systemctl is-enabled --quiet homekhelper-privileged.service
systemctl is-enabled --quiet homekhelperd.service
if [[ $component_worker_enabled == 1 ]]; then
    systemctl is-active --quiet homekhelper-wasm-component-worker.socket
    systemctl is-enabled --quiet homekhelper-wasm-component-worker.socket
    if systemctl is-enabled --quiet homekhelper-wasm-component-worker.service; then
        printf '%s\n' 'component worker service must be socket-activated, not directly enabled' >&2
        exit 1
    fi
else
    if tar --list --file "$input/release.tar" | grep --extended-regexp --quiet \
        'artifacts/homekhelper-wasm-component-worker|homekhelper-wasm-component-worker\.(service|socket)'; then
        printf '%s\n' 'default release archive unexpectedly contains the optional component worker' >&2
        exit 1
    fi
fi
test "$(systemctl show --property User --value homekhelperd.service)" = homekhelper
test "$(systemctl show --property Group --value homekhelperd.service)" = homekhelper
for binary in "${binaries[@]}"; do
    test "$(stat --format '%a %U %G' "/usr/bin/$binary")" = '755 root root'
done
printf 'HomeKhelper %s verified install health: ' "$version"
wait_for_health
"/usr/bin/homekhelper-diagnostics" > "$root/diagnostics-initial.log"
grep --fixed-strings --quiet 'health: ok' "$root/diagnostics-initial.log"
grep --fixed-strings --quiet 'installed artifacts: verified (' "$root/diagnostics-initial.log"

# Compare installed bytes with the exact digest inventory inside the signed archive.
tar --extract --to-stdout --file "$input/release.tar" "$package_name/ARTIFACTS.sha256" \
    > "$root/expected-artifacts.sha256"
declare -A expected_hashes=()
while read -r digest path; do
    expected_hashes[${path#artifacts/}]=$digest
done < "$root/expected-artifacts.sha256"
declare -A installed_hashes=()
for binary in "${binaries[@]}"; do
    installed_hashes[$binary]=$(sha256sum "/usr/bin/$binary" | cut -d ' ' -f 1)
    test "${installed_hashes[$binary]}" = "${expected_hashes[$binary]}"
    test "$(stat --format '%a %U %G' "/usr/bin/$binary")" = '755 root root'
done
stable_units=(homekhelperd.service homekhelper-privileged.service mnt-homekhelper-storage.mount)
if [[ $component_worker_enabled == 1 ]]; then
    stable_units+=(homekhelper-wasm-component-worker.service homekhelper-wasm-component-worker.socket)
fi
declare -A installed_unit_hashes=()
declare -A installed_unit_modes=()
declare -A previous_active_states=()
declare -A previous_enable_states=()
for unit in "${stable_units[@]}"; do
    test -f "/etc/systemd/system/$unit"
    installed_unit_hashes[$unit]=$(sha256sum "/etc/systemd/system/$unit" | cut -d ' ' -f 1)
    installed_unit_modes[$unit]=$(stat --format '%U:%G:%a' "/etc/systemd/system/$unit")
    previous_active_states[$unit]=$(systemctl is-active "$unit" 2>/dev/null || true)
    previous_enable_states[$unit]=$(systemctl is-enabled "$unit" 2>/dev/null || true)
done
test "${installed_unit_modes[homekhelperd.service]}" = root:root:644
test "${installed_unit_modes[homekhelper-privileged.service]}" = root:root:644
if [[ $component_worker_enabled == 1 ]]; then
    test "${installed_unit_modes[homekhelper-wasm-component-worker.service]}" = root:root:644
    test "${installed_unit_modes[homekhelper-wasm-component-worker.socket]}" = root:root:644
fi

# Validate the signed upgrade package before the negative-update rollback case. It carries the
# same candidate binaries and systemd files as the first install, under a monotonically newer
# release version.
"$wrapper" --archive "$input/upgrade-release.tar" \
    --manifest "$input/upgrade-release.manifest" \
    --signature "$input/upgrade-release.sig" --trust-directory "$trust" --enable \
    --allow-unsupported-filesystem > "$root/successful-upgrade.log" 2>&1
grep --fixed-strings --quiet 'HomeKhelper installation completed.' "$root/successful-upgrade.log"
for binary in "${binaries[@]}"; do
    test "$(sha256sum "/usr/bin/$binary" | cut -d ' ' -f 1)" = "${installed_hashes[$binary]}"
done
for unit in "${!installed_unit_hashes[@]}"; do
    test "$(sha256sum "/etc/systemd/system/$unit" | cut -d ' ' -f 1)" = "${installed_unit_hashes[$unit]}"
done
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
printf 'Post-upgrade service health (%s): ' "$upgrade_version"
wait_for_health
"/usr/bin/homekhelper-diagnostics" > "$root/diagnostics-upgraded.log"
grep --fixed-strings --quiet 'installed artifacts: verified (' "$root/diagnostics-upgraded.log"
readonly installed_recovery_hash=$(sha256sum /usr/lib/homekhelper/recover-debian-install.sh | cut -d ' ' -f 1)
test "$(stat --format '%U:%G:%a' /usr/lib/homekhelper/recover-debian-install.sh)" = root:root:755
temp_before=$(find /var/tmp -mindepth 1 -maxdepth 1 -name 'homekhelper-install.*' -printf '%f\n' | sort)

# Sparse guest-only inputs exercise the real privileged wrapper's file-size gates without
# writing multi-gigabyte data. They must be refused before a root-owned staging directory exists.
truncate --size 4294967297 "$input/oversized.tar"
if "$wrapper" --archive "$input/oversized.tar" --manifest "$input/release.manifest" \
    --signature "$input/release.sig" --trust-directory "$trust" \
    >"$root/oversized-archive.log" 2>&1; then
    printf '%s\n' 'verified installer accepted an archive above its input limit' >&2
    exit 1
fi
grep --fixed-strings --quiet 'release archive exceeds the 4294967296-byte safety limit' \
    "$root/oversized-archive.log"
truncate --size 65537 "$input/oversized.manifest"
if "$wrapper" --archive "$input/release.tar" --manifest "$input/oversized.manifest" \
    --signature "$input/release.sig" --trust-directory "$trust" \
    >"$root/oversized-manifest.log" 2>&1; then
    printf '%s\n' 'verified installer accepted a manifest above its input limit' >&2
    exit 1
fi
grep --fixed-strings --quiet 'release manifest exceeds the 65536-byte safety limit' \
    "$root/oversized-manifest.log"
truncate --size 4097 "$input/oversized.sig"
if "$wrapper" --archive "$input/release.tar" --manifest "$input/release.manifest" \
    --signature "$input/oversized.sig" --trust-directory "$trust" \
    >"$root/oversized-signature.log" 2>&1; then
    printf '%s\n' 'verified installer accepted a signature above its input limit' >&2
    exit 1
fi
grep --fixed-strings --quiet 'release signature exceeds the 4096-byte safety limit' \
    "$root/oversized-signature.log"
temp_after=$(find /var/tmp -mindepth 1 -maxdepth 1 -name 'homekhelper-install.*' -printf '%f\n' | sort)
test "$temp_before" = "$temp_after"
for binary in "${binaries[@]}"; do
    test "$(sha256sum "/usr/bin/$binary" | cut -d ' ' -f 1)" = "${installed_hashes[$binary]}"
done

# Corrupt a signed payload after installation. Rejection must happen before extraction or replace.
cp -- "$input/release.tar" "$input/tampered.tar"
printf x >> "$input/tampered.tar"
if "$wrapper" --archive "$input/tampered.tar" --manifest "$input/release.manifest" \
    --signature "$input/release.sig" --trust-directory "$trust" --enable \
    --allow-unsupported-filesystem >"$root/tampered.log" 2>&1; then
    printf '%s\n' 'signed installer accepted a tampered archive' >&2
    exit 1
fi
grep --fixed-strings --quiet 'release archive digest does not match signed manifest' "$root/tampered.log"
for binary in "${binaries[@]}"; do
    test "$(sha256sum "/usr/bin/$binary" | cut -d ' ' -f 1)" = "${installed_hashes[$binary]}"
    test "$(stat --format '%U:%G:%a' "/usr/bin/$binary")" = root:root:755
done
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
systemctl is-enabled --quiet homekhelper-privileged.service
systemctl is-enabled --quiet homekhelperd.service
if [[ $component_worker_enabled == 1 ]]; then
    systemctl is-active --quiet homekhelper-wasm-component-worker.socket
    systemctl is-enabled --quiet homekhelper-wasm-component-worker.socket
    if systemctl is-enabled --quiet homekhelper-wasm-component-worker.service; then
        printf '%s\n' 'failed update changed worker activation away from its socket' >&2
        exit 1
    fi
fi
printf 'Post-tamper service health: '
wait_for_health
temp_after=$(find /var/tmp -mindepth 1 -maxdepth 1 -name 'homekhelper-install.*' -printf '%f\n' | sort)
test "$temp_before" = "$temp_after"

# This archive has a valid signature and a correct hash inventory, so it reaches the installer.
# Its daemon exits immediately, forcing the install transaction to restore the previous package.
if "$wrapper" --archive "$input/broken-release.tar" \
    --manifest "$input/broken-release.manifest" --signature "$input/broken-release.sig" \
    --trust-directory "$trust" --enable --allow-unsupported-filesystem \
    >"$root/broken-update.log" 2>&1; then
    printf '%s\n' 'installer accepted a release whose daemon cannot start' >&2
    exit 1
fi
grep --fixed-strings --quiet 'restoring the previous executable and unit set' "$root/broken-update.log"
grep --fixed-strings --quiet 'rollback restored the previous files and service state' "$root/broken-update.log"
for binary in "${binaries[@]}"; do
    test "$(sha256sum "/usr/bin/$binary" | cut -d ' ' -f 1)" = "${installed_hashes[$binary]}"
done
for unit in "${!installed_unit_hashes[@]}"; do
    test "$(sha256sum "/etc/systemd/system/$unit" | cut -d ' ' -f 1)" = "${installed_unit_hashes[$unit]}"
    test "$(stat --format '%U:%G:%a' "/etc/systemd/system/$unit")" = "${installed_unit_modes[$unit]}"
    test "$(systemctl is-active "$unit" 2>/dev/null || true)" = "${previous_active_states[$unit]}"
    test "$(systemctl is-enabled "$unit" 2>/dev/null || true)" = "${previous_enable_states[$unit]}"
done
test "$(sha256sum /usr/lib/homekhelper/recover-debian-install.sh | cut -d ' ' -f 1)" = "$installed_recovery_hash"
test "$(stat --format '%U:%G:%a' /usr/lib/homekhelper/recover-debian-install.sh)" = root:root:755
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
systemctl is-enabled --quiet homekhelper-privileged.service
systemctl is-enabled --quiet homekhelperd.service
printf 'Post-rollback service health: '
wait_for_health
test -z "$(find /var/tmp -mindepth 1 -maxdepth 1 \( \
    -name 'homekhelper-install.*' -o -name 'homekhelper-installer-rollback.*' \) \
    -printf '%f\n' | sort)"

# Simulate a process crash after an update replaced the daemon and one unit. The durable journal
# is shaped exactly like the installer's manifest and snapshots; recovery must restore bytes,
# permissions, service enablement and health from that saved state.
recovery_transaction="/var/tmp/homekhelper-installer-rollback.recovery-e2e-$(date -u +%s)-$RANDOM-$$"
install --directory --owner root --group root --mode 0700 "$recovery_transaction"
recovery_homekhelperd_active=inactive
systemctl is-active --quiet homekhelperd.service \
    && recovery_homekhelperd_active=active
recovery_privileged_active=inactive
systemctl is-active --quiet homekhelper-privileged.service \
    && recovery_privileged_active=active
recovery_targets=(
    usr/bin/homekhelperd
    usr/bin/homekhelper-privileged
    etc/systemd/system/homekhelperd.service
    etc/systemd/system/mnt-homekhelper-storage.mount
    etc/systemd/system/homekhelper-privileged.service
    usr/lib/homekhelper/recover-debian-install.sh
)
recovery_units=(homekhelper-privileged.service homekhelperd.service)
if [[ $component_worker_enabled == 1 ]]; then
    # The worker socket is an enabled, independently supervised activation unit. Include its
    # state in this interruption fixture because restarting the privileged helper stops its
    # Requires= socket; recovery must restore the socket after restarting the helper.
    recovery_units+=(homekhelper-wasm-component-worker.socket)
fi
for relative in "${recovery_targets[@]}"; do
    cp -a -- "/$relative" "$recovery_transaction/_${relative//\//_}"
done
# A running executable cannot be overwritten in place on Linux. Model the installer stopping the
# daemon before it replaces payload files, while retaining the pre-update service state in journal.
systemctl stop homekhelperd.service
cat > /usr/bin/homekhelperd <<'INTERRUPTED_DAEMON'
#!/bin/sh
exit 42
INTERRUPTED_DAEMON
chmod 0755 /usr/bin/homekhelperd
printf '\n# interrupted-update recovery fixture\n' >> /etc/systemd/system/homekhelperd.service
{
    printf '%s\n' 'format homekhelper-installer-recovery-v1'
    for relative in "${recovery_targets[@]}"; do
        backup="$recovery_transaction/_${relative//\//_}"
        source_hash=$(sha256sum -- "/$relative" | cut -d' ' -f1)
        backup_hash=$(sha256sum -- "$backup" | cut -d' ' -f1)
        printf 'file %s present %s %s\n' "$relative" "$source_hash" "$backup_hash"
    done
    for unit in "${recovery_units[@]}"; do
        active=inactive
        case "$unit" in
            homekhelperd.service) active=$recovery_homekhelperd_active ;;
            homekhelper-privileged.service) active=$recovery_privileged_active ;;
            homekhelper-wasm-component-worker.socket)
                systemctl is-active --quiet "$unit" && active=active
                ;;
        esac
        enabled=disabled
        enabled_state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ $enabled_state == enabled || $enabled_state == enabled-runtime ]] && enabled=$enabled_state
        printf 'service %s %s %s\n' "$unit" "$active" "$enabled"
    done
    printf '%s\n' ready
} > "$recovery_transaction/manifest"
chmod 0600 "$recovery_transaction/manifest"
if /usr/bin/homekhelper-diagnostics > "$root/diagnostics-pending.log" 2>&1; then
    printf '%s\n' 'diagnostics failed to flag an interrupted installer transaction' >&2
    exit 1
fi
grep --fixed-strings --quiet 'interrupted install snapshot exists' "$root/diagnostics-pending.log"
/usr/lib/homekhelper/recover-debian-install.sh --recover
for binary in "${binaries[@]}"; do
    test "$(sha256sum "/usr/bin/$binary" | cut -d' ' -f1)" = "${installed_hashes[$binary]}"
    test "$(stat --format '%U:%G:%a' "/usr/bin/$binary")" = root:root:755
done
for unit in "${!installed_unit_hashes[@]}"; do
    test "$(sha256sum "/etc/systemd/system/$unit" | cut -d' ' -f1)" = "${installed_unit_hashes[$unit]}"
    test "$(stat --format '%U:%G:%a' "/etc/systemd/system/$unit")" = "${installed_unit_modes[$unit]}"
    test "$(systemctl is-active "$unit" 2>/dev/null || true)" = "${previous_active_states[$unit]}"
    test "$(systemctl is-enabled "$unit" 2>/dev/null || true)" = "${previous_enable_states[$unit]}"
done
test ! -e "$recovery_transaction"
wait_for_health
"/usr/bin/homekhelper-diagnostics" > "$root/diagnostics-recovered.log"
grep --fixed-strings --quiet 'health: ok' "$root/diagnostics-recovered.log"
test -z "$(find /var/tmp -mindepth 1 -maxdepth 1 -name 'homekhelper-installer-rollback.*' -print -quit)"
printf '%s\n' 'signed candidate install, same-payload successful upgrade, diagnostics, tamper rejection, failed-upgrade rollback and interrupted-update recovery passed'
REMOTE

printf '%s\n' 'Signed verified installer Debian VM E2E passed.'
