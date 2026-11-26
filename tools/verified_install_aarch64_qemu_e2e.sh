#!/usr/bin/env bash
# Signed Debian 13 ARM64 install check in an isolated QEMU TCG guest.
set -Ee -o pipefail
umask 077

usage() {
    cat <<'USAGE'
Usage: HOMEKHELPER_RUN_VERIFIED_INSTALL_AARCH64_QEMU_E2E=1 \
  HOMEKHELPER_AARCH64_VM_BASE_QCOW2=/path/debian13-arm64.qcow2 \
  HOMEKHELPER_AARCH64_ARTIFACT_DIRECTORY=/path/native-arm64-artifacts \
  HOMEKHELPER_AARCH64_BUILD_ATTESTATION=/path/build-attestation.json \
  HOMEKHELPER_AARCH64_BUILD_SIGNATURE=/path/build-attestation.sig \
  HOMEKHELPER_AARCH64_BUILD_PUBLIC_KEY=/trusted/path/build-attestation.pub.pem \
  HOMEKHELPER_AARCH64_VM_SSH_KEY=/path/root-ssh-key \
  tools/verified_install_aarch64_qemu_e2e.sh

The prepared Debian 13 ARM64 QCOW2 must permit root SSH and already contain systemd,
curl, setfacl and openssh-server. The runner boots a temporary QCOW2 overlay, uses
single-vCPU QEMU TCG and restricts guest networking to an SSH forward on 127.0.0.1.
It never writes to the supplied base image or formats a disk.

The artifact directory must be accompanied by a detached Ed25519 build attestation and signature.
The public key must be provisioned independently and stored outside the artifact directory. The
signed statement binds the exact executable digests, clean source commit, Cargo.lock, toolchain,
native ARM64 target and release profile; an artifact directory alone is never accepted.

For Btrfs qualification, also supply HOMEKHELPER_AARCH64_BTRFS_BASE_QCOW2 pointing to
a separate, prepared Debian 13 ARM64 QCOW2 with /var/lib on Btrfs. Its image must have
no backing file. Without it, the disposable guest uses the explicit unsupported-FS
test override and makes no Btrfs guarantee.
USAGE
}
fail() { printf 'verified ARM64 installer QEMU E2E: %s\n' "$1" >&2; exit 1; }

if [[ $# -gt 0 && $1 == --help ]]; then usage; exit 0; fi
[[ $# -eq 0 ]] || { usage >&2; exit 2; }
[[ $HOMEKHELPER_RUN_VERIFIED_INSTALL_AARCH64_QEMU_E2E == 1 ]] \
    || fail 'explicit opt-in HOMEKHELPER_RUN_VERIFIED_INSTALL_AARCH64_QEMU_E2E=1 is required'
[[ -n $HOMEKHELPER_AARCH64_VM_BASE_QCOW2 ]] \
    || fail 'set HOMEKHELPER_AARCH64_VM_BASE_QCOW2'
[[ -n $HOMEKHELPER_AARCH64_ARTIFACT_DIRECTORY ]] \
    || fail 'set HOMEKHELPER_AARCH64_ARTIFACT_DIRECTORY'
[[ -n ${HOMEKHELPER_AARCH64_BUILD_ATTESTATION:-} ]] \
    || fail 'set HOMEKHELPER_AARCH64_BUILD_ATTESTATION'
[[ -n ${HOMEKHELPER_AARCH64_BUILD_SIGNATURE:-} ]] \
    || fail 'set HOMEKHELPER_AARCH64_BUILD_SIGNATURE'
[[ -n ${HOMEKHELPER_AARCH64_BUILD_PUBLIC_KEY:-} ]] \
    || fail 'set HOMEKHELPER_AARCH64_BUILD_PUBLIC_KEY to an independently trusted key'
[[ -n $HOMEKHELPER_AARCH64_VM_SSH_KEY ]] || fail 'set HOMEKHELPER_AARCH64_VM_SSH_KEY'
[[ -f $HOMEKHELPER_AARCH64_VM_BASE_QCOW2 && ! -L $HOMEKHELPER_AARCH64_VM_BASE_QCOW2 ]] \
    || fail 'base image must be a regular non-symlink file'
[[ -d $HOMEKHELPER_AARCH64_ARTIFACT_DIRECTORY && ! -L $HOMEKHELPER_AARCH64_ARTIFACT_DIRECTORY ]] \
    || fail 'artifact directory must be a real non-symlink directory'
[[ -f $HOMEKHELPER_AARCH64_VM_SSH_KEY && ! -L $HOMEKHELPER_AARCH64_VM_SSH_KEY ]] \
    || fail 'SSH key must be a regular non-symlink file'
for input in "$HOMEKHELPER_AARCH64_BUILD_ATTESTATION" \
    "$HOMEKHELPER_AARCH64_BUILD_SIGNATURE" "$HOMEKHELPER_AARCH64_BUILD_PUBLIC_KEY"; do
    [[ -f $input && ! -L $input ]] \
        || fail "build provenance input must be a regular non-symlink file: $input"
done

readonly source_root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
readonly base_image=$(realpath --canonicalize-existing -- "$HOMEKHELPER_AARCH64_VM_BASE_QCOW2")
readonly artifact_directory=$(realpath --canonicalize-existing -- "$HOMEKHELPER_AARCH64_ARTIFACT_DIRECTORY")
readonly ssh_key=$(realpath --canonicalize-existing -- "$HOMEKHELPER_AARCH64_VM_SSH_KEY")
firmware_code=$HOMEKHELPER_AARCH64_EFI_CODE
firmware_vars=$HOMEKHELPER_AARCH64_EFI_VARS
ssh_port=$HOMEKHELPER_AARCH64_VM_SSH_PORT
memory_mib=$HOMEKHELPER_AARCH64_VM_MEMORY_MIB
btrfs_image=$HOMEKHELPER_AARCH64_BTRFS_BASE_QCOW2
[[ -n $firmware_code ]] || firmware_code=/usr/share/edk2/aarch64/QEMU_EFI.fd
[[ -n $firmware_vars ]] || firmware_vars=/usr/share/edk2/aarch64/QEMU_VARS.fd
[[ -n $ssh_port ]] || ssh_port=2242
[[ -n $memory_mib ]] || memory_mib=4096
version=0.0.0-arm64-e2e.$(date -u +%Y%m%d%H%M%S)
source_commit=$(git -C "$source_root" rev-parse HEAD)
[[ -z $(git -C "$source_root" status --porcelain=v1 --untracked-files=all) ]] \
    || fail 'source checkout must be clean so the attested commit identifies the exact source'
temporary_root=$(mktemp -d /tmp/homekhelper-arm64-install.XXXXXXXX)
remote_root=/tmp/homekhelper-arm64-install-e2e-$RANDOM-$$
known_hosts=$temporary_root/known_hosts
overlay_image=$temporary_root/guest-overlay.qcow2
vars_copy=$temporary_root/QEMU_VARS.fd
qemu_log=$temporary_root/qemu.log
ssh_target=root@127.0.0.1
qemu_pid=

cleanup() {
    if [[ -n $qemu_pid ]] && kill -0 "$qemu_pid" 2>/dev/null; then
        kill "$qemu_pid" 2>/dev/null || true
        wait "$qemu_pid" 2>/dev/null || true
    fi
    rm -rf -- "$temporary_root"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

for command in qemu-system-aarch64 qemu-img ssh scp ssh-keyscan file openssl tar sha256sum python3; do
    command -v "$command" >/dev/null || fail "missing required command: $command"
done
[[ $(uname -m) == x86_64 || $(uname -m) == aarch64 ]] \
    || fail "unsupported QEMU host architecture: $(uname -m)"
[[ -f $base_image && ! -L $base_image && -f $ssh_key && ! -L $ssh_key ]] \
    || fail 'base image and SSH key must be regular non-symlink files'
[[ -f $firmware_code && ! -L $firmware_code && -f $firmware_vars && ! -L $firmware_vars ]] \
    || fail 'AArch64 UEFI firmware code/variables files are missing or unsafe'
[[ $ssh_port =~ ^[1-9][0-9]{3,4}$ ]] && ((ssh_port <= 65535)) \
    || fail 'SSH port must be between 1000 and 65535'
[[ $memory_mib =~ ^[0-9]+$ ]] && ((memory_mib >= 2048 && memory_mib <= 16384)) \
    || fail 'guest memory must be between 2048 and 16384 MiB'
image_for_guest=$base_image
if [[ -n $btrfs_image ]]; then
    [[ -f $btrfs_image && ! -L $btrfs_image ]] \
        || fail 'Btrfs qualification image must be a regular non-symlink file'
    btrfs_image=$(realpath --canonicalize-existing -- "$btrfs_image")
    [[ -f $btrfs_image && ! -L $btrfs_image && $btrfs_image != "$base_image" ]] \
        || fail 'Btrfs qualification requires a separate regular QCOW2 base image'
    image_for_guest=$btrfs_image
fi
[[ $(qemu-img info --output=json -- "$image_for_guest" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("format", ""))') == qcow2 ]] \
    || fail 'the selected Debian base image must be QCOW2'
if [[ -n $btrfs_image ]]; then
    [[ $(qemu-img info --output=json -- "$image_for_guest" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin).get("backing-filename", ""))') == '' ]] \
        || fail 'Btrfs qualification image must not itself have a backing image'
fi

arm64_binaries=(homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec)
for binary in "${arm64_binaries[@]}"; do
    candidate=$artifact_directory/$binary
    [[ -f $candidate && ! -L $candidate && -x $candidate ]] \
        || fail "missing executable artifact: $binary"
    description=$(file -b -- "$candidate")
    [[ $description == *ELF* && $description == *aarch64* ]] \
        || fail "$binary is not an AArch64 ELF executable: $description"
done
optional_worker=0
if [[ -e $artifact_directory/homekhelper-wasm-component-worker \
    || -L $artifact_directory/homekhelper-wasm-component-worker ]]; then
    candidate=$artifact_directory/homekhelper-wasm-component-worker
    [[ -f $candidate && ! -L $candidate && -x $candidate ]] \
        || fail 'optional component worker artifact is unsafe'
    description=$(file -b -- "$candidate")
    [[ $description == *ELF* && $description == *aarch64* ]] \
        || fail "optional component worker is not an AArch64 ELF executable: $description"
    arm64_binaries+=(homekhelper-wasm-component-worker)
    optional_worker=1
fi
attestation_arguments=()
for binary in "${arm64_binaries[@]}"; do
    attestation_arguments+=(--binary "$binary")
done
python3 "$source_root/tools/verify_aarch64_build_attestation.py" \
    --attestation "$HOMEKHELPER_AARCH64_BUILD_ATTESTATION" \
    --signature "$HOMEKHELPER_AARCH64_BUILD_SIGNATURE" \
    --public-key "$HOMEKHELPER_AARCH64_BUILD_PUBLIC_KEY" \
    --source-root "$source_root" --source-commit "$source_commit" \
    --artifact-dir "$artifact_directory" "${attestation_arguments[@]}"

package_name=homekhelper-$version-linux-aarch64
package_root=$temporary_root/stage/$package_name
release_archive=$temporary_root/$package_name.tar
broken_root=$temporary_root/broken-stage/$package_name
broken_archive=$temporary_root/$package_name-broken.tar
signing_key=$temporary_root/operator-test-key.pem
release_attester=$source_root/tools/release_attest.sh
mkdir -p -- "$package_root/artifacts" "$package_root/packaging/systemd" "$broken_root"
cp -- "$source_root/LICENSE" "$package_root/"
cp -- "$source_root/packaging/install-debian.sh" "$source_root/packaging/install-fedora.sh" \
    "$source_root/packaging/install-verified-debian.sh" \
    "$source_root/packaging/release-inputs.sh" "$source_root/packaging/recover-debian-install.sh" \
    "$source_root/packaging/verify-release.sh" "$source_root/packaging/README.md" \
    "$package_root/packaging/"
cp -- "$source_root/tools/installed_diagnostics.sh" \
    "$package_root/packaging/homekhelper-diagnostics.sh"
cp -- "$source_root/tools/release_attest.sh" \
    "$package_root/packaging/homekhelper-release-attest.sh"
cp -- "$source_root/tools/reproducible_archive.sh" \
    "$package_root/packaging/homekhelper-reproducible-archive.sh"
cp -- "$source_root"/packaging/systemd/*.service \
    "$source_root"/packaging/systemd/*.socket "$package_root/packaging/systemd/"
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    install -m 0755 -- "$artifact_directory/$binary" "$package_root/artifacts/$binary"
done
if [[ $optional_worker == 1 ]]; then
    install -m 0755 -- "$artifact_directory/homekhelper-wasm-component-worker" \
        "$package_root/artifacts/homekhelper-wasm-component-worker"
else
    rm -f -- "$package_root/packaging/systemd/homekhelper-wasm-component-worker.service" \
        "$package_root/packaging/systemd/homekhelper-wasm-component-worker.socket"
fi
(
    cd -- "$package_root"
    sha256sum artifacts/* > ARTIFACTS.sha256
)
{
    printf 'format homekhelper-release-package-v1\n'
    printf 'version %s\ntarget linux-aarch64\ncommit %s\ntag v%s' \
        "$version" "$source_commit" "$version"
} > "$package_root/RELEASE-METADATA.txt"
"$source_root/tools/reproducible_archive.sh" \
    "$temporary_root/stage" "$release_archive" "$package_name"

# A separately signed daemon that exits immediately exercises rollback of an actual update.
cp -a -- "$package_root/." "$broken_root/"
cat > "$broken_root/artifacts/homekhelperd" <<'BROKEN_DAEMON'
#!/bin/sh
exit 42
BROKEN_DAEMON
chmod 0755 "$broken_root/artifacts/homekhelperd"
(
    cd -- "$broken_root"
    sha256sum artifacts/* > ARTIFACTS.sha256
)
"$source_root/tools/reproducible_archive.sh" \
    "$temporary_root/broken-stage" "$broken_archive" "$package_name"
openssl genpkey -algorithm ED25519 -out "$signing_key"
chmod 0600 "$signing_key"
openssl pkey -in "$signing_key" -pubout -out "$temporary_root/operator-test-key.pub.pem"
"$release_attester" sign "$release_archive" "$temporary_root/release.manifest" \
    "$temporary_root/release.sig" "$signing_key" arm64-e2e "$version" linux-aarch64 "$source_commit"
"$release_attester" sign "$broken_archive" "$temporary_root/broken-release.manifest" \
    "$temporary_root/broken-release.sig" "$signing_key" arm64-e2e "$version" linux-aarch64 "$source_commit"

cp -- "$firmware_vars" "$vars_copy"
qemu-img create -f qcow2 -F qcow2 -b "$image_for_guest" "$overlay_image" >/dev/null
qemu-system-aarch64 \
    -name homekhelper-debian13-arm64-installer-test \
    -machine virt,accel=tcg -cpu max -smp 1 -m "$memory_mib" \
    -nographic -monitor none -serial "file:$temporary_root/serial.log" \
    -pidfile "$temporary_root/qemu.pid" \
    -drive "if=pflash,format=raw,readonly=on,file=$firmware_code" \
    -drive "if=pflash,format=raw,file=$vars_copy" \
    -drive "if=none,id=rootdisk,format=qcow2,file=$overlay_image" \
    -device virtio-blk-device,drive=rootdisk \
    -netdev "user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:$ssh_port-:22" \
    -device virtio-net-device,netdev=net0 >"$qemu_log" 2>&1 &
qemu_pid=$!
for attempt in {1..120}; do
    if ssh-keyscan -T 2 -p "$ssh_port" 127.0.0.1 > "$known_hosts" 2>/dev/null \
        && [[ -s $known_hosts ]]; then
        chmod 0600 "$known_hosts"
        break
    fi
    kill -0 "$qemu_pid" 2>/dev/null || { cat "$qemu_log" >&2; fail 'QEMU exited before SSH was ready'; }
    sleep 2
done
[[ -s $known_hosts ]] || { cat "$temporary_root/serial.log" >&2 || true; fail 'guest SSH did not become ready'; }
ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}
scp_vm() {
    scp -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" "$@"
}
ssh_vm 'virt=$(systemd-detect-virt --vm); case "$virt" in qemu|kvm) ;; *) exit 1 ;; esac; . /etc/os-release; test "$ID" = debian && test "$VERSION_ID" = 13 && test "$(uname -m)" = aarch64' \
    || fail 'guest must be Debian 13 ARM64 under QEMU'
ssh_vm 'test "$(id -u)" = 0 && command -v systemctl >/dev/null && command -v curl >/dev/null && command -v setfacl >/dev/null && command -v findmnt >/dev/null' \
    || fail 'guest needs root SSH and preinstalled systemd, curl, setfacl and findmnt'
if [[ -n $btrfs_image ]]; then
    ssh_vm 'test "$(findmnt --noheadings --output FSTYPE --target /var/lib | tr -d "[:space:]")" = btrfs' \
        || fail 'separate Btrfs guest base must mount /var/lib as Btrfs'
else
    ssh_vm 'test "$(findmnt --noheadings --output FSTYPE --target /var/lib | tr -d "[:space:]")" = ext4' \
        || fail 'the default installer path requires an ext4 guest; use the separate Btrfs base for qualification'
fi
ssh_vm "install --directory --mode 0700 '$remote_root/input' '$remote_root/bootstrap'"
scp_vm "$release_archive" "$temporary_root/release.manifest" "$temporary_root/release.sig" \
    "$broken_archive" "$temporary_root/broken-release.manifest" "$temporary_root/broken-release.sig" \
    "$temporary_root/operator-test-key.pub.pem" "$ssh_target:$remote_root/input/"
scp_vm "$source_root/packaging/install-verified-debian.sh" \
    "$source_root/packaging/release-inputs.sh" "$source_root/packaging/verify-release.sh" \
    "$source_root/tools/release_attest.sh" "$ssh_target:$remote_root/bootstrap/"
ssh_vm "cp '$remote_root/bootstrap/release_attest.sh' '$remote_root/bootstrap/homekhelper-release-attest.sh'"
filesystem_override=--allow-unsupported-filesystem
if [[ -n $btrfs_image ]]; then filesystem_override=; fi
ssh_vm "bash -s -- '$remote_root' '$version' '$filesystem_override'" <<'REMOTE'
set -Eeuo pipefail
root=$1
version=$2
filesystem_override=$3
input=$root/input
bootstrap=$root/bootstrap
package_name=homekhelper-$version-linux-aarch64
trust=$root/trust
wrapper=$bootstrap/install-verified-debian.sh
diagnostics=$root/diagnostics.sh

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
    "$bootstrap/release-inputs.sh" "$bootstrap/release_attest.sh" \
    "$bootstrap/homekhelper-release-attest.sh"
if [[ -e /var/lib/homekhelper-generations/current || -L /var/lib/homekhelper-generations/current ]]; then
    printf '%s\n' 'signed installer E2E requires no active generation' >&2
    exit 1
fi
"$bootstrap/release_attest.sh" trust-add "$input/operator-test-key.pub.pem" arm64-e2e "$trust" \
    "$("$bootstrap/release_attest.sh" fingerprint "$input/operator-test-key.pub.pem")"
"$wrapper" --archive "$input/release.tar" --manifest "$input/release.manifest" \
    --signature "$input/release.sig" --trust-directory "$trust" --enable $filesystem_override
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
systemctl is-enabled --quiet homekhelper-privileged.service
systemctl is-enabled --quiet homekhelperd.service
test "$(systemctl show --property User --value homekhelperd.service)" = homekhelper
test "$(systemctl show --property Group --value homekhelperd.service)" = homekhelper
tar --extract --to-stdout --file "$input/release.tar" \
    "$package_name/packaging/homekhelper-diagnostics.sh" > "$diagnostics"
chmod 0755 "$diagnostics"
"$diagnostics" > "$root/diagnostics-initial.log"
grep --fixed-strings --quiet 'health: ok' "$root/diagnostics-initial.log"
grep --fixed-strings --quiet 'installed artifacts: verified (' "$root/diagnostics-initial.log"
wait_for_health

tar --extract --to-stdout --file "$input/release.tar" \
    "$package_name/ARTIFACTS.sha256" > "$root/expected-artifacts.sha256"
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    expected=$(awk -v path="artifacts/$binary" '$2 == path { print $1 }' "$root/expected-artifacts.sha256")
    test -n "$expected"
    test "$(sha256sum "/usr/bin/$binary" | cut -d ' ' -f 1)" = "$expected"
done
daemon_unit_hash=$(sha256sum /etc/systemd/system/homekhelperd.service | cut -d ' ' -f 1)
helper_unit_hash=$(sha256sum /etc/systemd/system/homekhelper-privileged.service | cut -d ' ' -f 1)
daemon_unit_mode=$(stat --format '%U:%G:%a' /etc/systemd/system/homekhelperd.service)
helper_unit_mode=$(stat --format '%U:%G:%a' /etc/systemd/system/homekhelper-privileged.service)
recovery_hash=$(sha256sum /usr/lib/homekhelper/recover-debian-install.sh | cut -d ' ' -f 1)
daemon_active=$(systemctl is-active homekhelperd.service)
helper_active=$(systemctl is-active homekhelper-privileged.service)
daemon_enabled=$(systemctl is-enabled homekhelperd.service)
helper_enabled=$(systemctl is-enabled homekhelper-privileged.service)

if "$wrapper" --archive "$input/broken-release.tar" \
    --manifest "$input/broken-release.manifest" --signature "$input/broken-release.sig" \
    --trust-directory "$trust" --enable $filesystem_override > "$root/broken-update.log" 2>&1; then
    printf '%s\n' 'installer accepted a signed release whose daemon cannot start' >&2
    exit 1
fi
grep --fixed-strings --quiet 'rollback restored the previous files and service state' "$root/broken-update.log"
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    expected=$(awk -v path="artifacts/$binary" '$2 == path { print $1 }' "$root/expected-artifacts.sha256")
    test "$(sha256sum "/usr/bin/$binary" | cut -d ' ' -f 1)" = "$expected"
done
test "$(sha256sum /etc/systemd/system/homekhelperd.service | cut -d ' ' -f 1)" = "$daemon_unit_hash"
test "$(sha256sum /etc/systemd/system/homekhelper-privileged.service | cut -d ' ' -f 1)" = "$helper_unit_hash"
test "$(stat --format '%U:%G:%a' /etc/systemd/system/homekhelperd.service)" = "$daemon_unit_mode"
test "$(stat --format '%U:%G:%a' /etc/systemd/system/homekhelper-privileged.service)" = "$helper_unit_mode"
test "$(sha256sum /usr/lib/homekhelper/recover-debian-install.sh | cut -d ' ' -f 1)" = "$recovery_hash"
systemctl is-active --quiet homekhelper-privileged.service
systemctl is-active --quiet homekhelperd.service
test "$(systemctl is-active homekhelperd.service)" = "$daemon_active"
test "$(systemctl is-active homekhelper-privileged.service)" = "$helper_active"
test "$(systemctl is-enabled homekhelperd.service)" = "$daemon_enabled"
test "$(systemctl is-enabled homekhelper-privileged.service)" = "$helper_enabled"
wait_for_health
"$diagnostics" > "$root/diagnostics-after-rollback.log"
grep --fixed-strings --quiet 'health: ok' "$root/diagnostics-after-rollback.log"
printf '%s\n' 'signed Debian 13 ARM64 install, service health, diagnostics and rollback passed'
REMOTE

printf '%s\n' 'Signed verified installer Debian 13 ARM64 QEMU TCG E2E passed.'
