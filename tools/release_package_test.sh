#!/usr/bin/env bash
# Exercise clean-tag gating and deterministic target-specific packaging in a throwaway repository.
set -Eeuo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-release-package.XXXXXXXX")
readonly fixture="$temporary_directory/repo"
readonly artifact_directory="$temporary_directory/artifacts"
readonly extraction_directory="$temporary_directory/extracted"
trap 'rm -rf -- "$temporary_directory"' EXIT

"$root_directory/packaging/install-verified-debian.sh" --help \
    > "$temporary_directory/installer-help.out" 2> "$temporary_directory/installer-help.err"
grep --fixed-strings --quiet 'Usage: sudo packaging/install-verified-debian.sh' \
    "$temporary_directory/installer-help.out"
[[ ! -s $temporary_directory/installer-help.err ]]
"$root_directory/packaging/install-from-url.sh" --help \
    > "$temporary_directory/online-installer-help.out"
grep --fixed-strings --quiet 'Usage: sudo packaging/install-from-url.sh' \
    "$temporary_directory/online-installer-help.out"
if "$root_directory/packaging/install-verified-debian.sh" --archive \
    > "$temporary_directory/installer-usage.out" 2> "$temporary_directory/installer-usage.err"; then
    printf '%s\n' 'verified installer accepted missing release arguments' >&2
    exit 1
fi
[[ -s $temporary_directory/installer-usage.err ]]

mkdir -p -- "$fixture/tools" "$fixture/packaging/systemd" "$fixture/packaging/launchd" \
    "$fixture/packaging/reverse-proxy/nginx" \
    "$fixture/web" \
    "$artifact_directory" "$extraction_directory"
python3 "$root_directory/tools/github_release_download_test.py"
python3 "$root_directory/tools/install_from_url_test.py"
cp -- "$root_directory/tools/release_package.sh" "$fixture/tools/"
cp -- "$root_directory/tools/reproducible_archive.sh" "$fixture/tools/"
cp -- "$root_directory/tools/installed_diagnostics.sh" "$fixture/tools/"
cp -- "$root_directory/tools/create_core_payload_manifest.py" "$fixture/tools/"
cp -R -- "$root_directory/web/." "$fixture/web/"
cp -- "$root_directory/LICENSE" "$fixture/"
cp -- "$root_directory/packaging/install-debian.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/install-fedora.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/install-verified-debian.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/install-from-url.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/github-release-download.py" "$fixture/packaging/"
cp -- "$root_directory/packaging/installer-health.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/release-inputs.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/recover-debian-install.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/verify-release.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/homekhelper-builder-setup.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/README.md" "$fixture/packaging/"
cp -- "$root_directory/packaging/reverse-proxy/nginx/homekhelper-builder.conf" \
    "$fixture/packaging/reverse-proxy/nginx/"
cp -- "$root_directory"/packaging/systemd/*.service "$fixture/packaging/systemd/"
cp -- "$root_directory"/packaging/systemd/*.socket "$fixture/packaging/systemd/"
cp -- "$root_directory"/packaging/systemd/*.mount "$fixture/packaging/systemd/"
# Replace the fixture's installer with a sentinel so this test can prove that the local
# verification-only path never crosses into a system-install action.
cat > "$fixture/packaging/install-debian.sh" <<'SENTINEL'
#!/usr/bin/env bash
set -Eeuo pipefail
: "${HOMEKHELPER_TEST_INSTALL_MARKER:?}"
printf '%s\n' 'installer unexpectedly invoked' > "$HOMEKHELPER_TEST_INSTALL_MARKER"
SENTINEL
chmod 0755 "$fixture/packaging/install-debian.sh"
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd \
    homekhelper-wasm-component-worker homectl corec; do
    install -m 0755 -- /bin/true "$artifact_directory/$binary"
done

git -C "$fixture" init -q
git -C "$fixture" config user.name 'Release Package Test'
git -C "$fixture" config user.email 'release-package-test@example.invalid'
git -C "$fixture" add LICENSE tools packaging web
git -C "$fixture" commit -qm 'fixture release source'
git -C "$fixture" tag -a v1.2.3 -m 'HomeKhelper v1.2.3'

"$fixture/tools/release_package.sh" "$artifact_directory" 1.2.3 linux-x86_64 \
    "$temporary_directory/first.tar"
"$fixture/tools/release_package.sh" "$artifact_directory" 1.2.3 linux-x86_64 \
    "$temporary_directory/second.tar"
cmp --silent -- "$temporary_directory/first.tar" "$temporary_directory/second.tar"
tar --extract --file "$temporary_directory/first.tar" --directory "$extraction_directory"
readonly extracted_package="$extraction_directory/homekhelper-1.2.3-linux-x86_64"

# Exercise the actual online-installer -> verified-installer handoff without a public release,
# root privileges, or system mutation. The fake fetcher only supplies local bytes and the digest;
# independent downloader tests cover the HTTPS/GitHub API behaviour.
readonly online_installer="$temporary_directory/online-installer"
readonly installer_marker="$temporary_directory/installer-was-invoked"
readonly online_bad_archive="$temporary_directory/homekhelper-v1.2.3-linux-x86_64-tampered.tar"
online_expected_digest=$(sha256sum -- "$temporary_directory/first.tar")
online_expected_digest=${online_expected_digest%% *}
mkdir -- "$online_installer"
cp -- "$extracted_package/packaging/install-from-url.sh" \
    "$extracted_package/packaging/install-verified-debian.sh" \
    "$extracted_package/packaging/verify-release.sh" \
    "$extracted_package/packaging/release-inputs.sh" \
    "$online_installer/"
cat > "$online_installer/github-release-download.py" <<'FETCHER'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ $# -eq 3 ]]
cp -- "$HOMEKHELPER_TEST_RELEASE_ARCHIVE" "$3"
printf '%s\n' "$HOMEKHELPER_TEST_EXPECTED_SHA256"
FETCHER
chmod 0755 "$online_installer/install-from-url.sh" \
    "$online_installer/install-verified-debian.sh" \
    "$online_installer/verify-release.sh" \
    "$online_installer/github-release-download.py"
export HOMEKHELPER_TEST_INSTALL_MARKER="$installer_marker"
export HOMEKHELPER_TEST_RELEASE_ARCHIVE="$temporary_directory/first.tar"
export HOMEKHELPER_TEST_EXPECTED_SHA256="$online_expected_digest"
"$online_installer/install-from-url.sh" --version 1.2.3 --verify-only \
    > "$temporary_directory/online-verify.out"
grep --fixed-strings --quiet 'verification-only; no installation performed' \
    "$temporary_directory/online-verify.out"
[[ ! -e $installer_marker ]]
cp -- "$temporary_directory/first.tar" "$online_bad_archive"
printf x >> "$online_bad_archive"
export HOMEKHELPER_TEST_RELEASE_ARCHIVE="$online_bad_archive"
if "$online_installer/install-from-url.sh" --version 1.2.3 --verify-only \
    > "$temporary_directory/online-tampered.out" 2>&1; then
    printf '%s\n' 'online verification-only accepted an archive whose bytes differ from GitHub digest' >&2
    exit 1
fi
grep --fixed-strings --quiet 'release archive SHA-256 does not match expected digest' \
    "$temporary_directory/online-tampered.out"
[[ ! -e $installer_marker ]]
if "$online_installer/install-from-url.sh" --version 1.2.3 --verify-only --enable \
    > /dev/null 2>&1; then
    printf '%s\n' 'online verification-only accepted the service-enable flag' >&2
    exit 1
fi
[[ ! -e $installer_marker ]]
verify_archive() {
    local archive=$1 destination=$2 verifier=${3:-$extracted_package/packaging/verify-release.sh}
    local digest canonical_directory canonical_archive
    canonical_directory=$(mktemp -d "$temporary_directory/canonical.XXXXXXXX")
    canonical_archive="$canonical_directory/homekhelper-v1.2.3-linux-x86_64.tar"
    cp -- "$archive" "$canonical_archive"
    digest=$(sha256sum -- "$canonical_archive")
    digest=${digest%% *}
    "$verifier" "$canonical_archive" "$digest" "$destination"
    local result=$?
    rm -rf -- "$canonical_directory"
    return "$result"
}
grep -Fxq 'target linux-x86_64' "$extracted_package/RELEASE-METADATA.txt"
test -f "$extracted_package/CORE-PAYLOADS.json"
test -f "$extracted_package/web/app.js"
test -f "$temporary_directory/first-core-payloads.json"
cmp --silent "$temporary_directory/first-core-payloads.json" \
    "$extracted_package/CORE-PAYLOADS.json"

# The published sidecar must match the verified manifest inside the archive. A mismatch fails
# the release gate before the later release-creation/upload step can make anything public.
readonly mismatched_payload_asset="$temporary_directory/mismatched-core-payloads.json"
readonly mismatched_payload_checksum="$mismatched_payload_asset.sha256"
readonly publish_marker="$temporary_directory/release-was-published"
cp -- "$temporary_directory/first-core-payloads.json" "$mismatched_payload_asset"
(
    cd -- "$temporary_directory"
    sha256sum -- "$(basename "$mismatched_payload_asset")" \
        > "$(basename "$mismatched_payload_checksum")"
)
printf ' ' >> "$mismatched_payload_asset"
if (
    cd -- "$temporary_directory"
    sha256sum --check --strict "$(basename "$mismatched_payload_checksum")" >/dev/null 2>&1 \
        && cmp --silent "$mismatched_payload_asset" "$extracted_package/CORE-PAYLOADS.json"
); then
    touch -- "$publish_marker"
fi
[[ ! -e $publish_marker ]]
(
    cd -- "$temporary_directory"
    sha256sum -- "$(basename "$mismatched_payload_asset")" \
        > "$(basename "$mismatched_payload_checksum")"
)
if (
    cd -- "$temporary_directory"
    sha256sum --check --strict "$(basename "$mismatched_payload_checksum")" >/dev/null \
        && cmp --silent "$mismatched_payload_asset" "$extracted_package/CORE-PAYLOADS.json"
); then
    touch -- "$publish_marker"
fi
[[ ! -e $publish_marker ]]
test -x "$extracted_package/packaging/homekhelper-diagnostics.sh"
test -x "$extracted_package/packaging/install-verified-debian.sh"
test -x "$extracted_package/packaging/install-from-url.sh"
test -x "$extracted_package/packaging/install-fedora.sh"
test -f "$extracted_package/packaging/installer-health.sh"
test -f "$extracted_package/packaging/release-inputs.sh"
test -x "$extracted_package/packaging/recover-debian-install.sh"
test -x "$extracted_package/packaging/verify-release.sh"
test -x "$extracted_package/packaging/homekhelper-builder-setup.sh"
test -f "$extracted_package/packaging/reverse-proxy/nginx/homekhelper-builder.conf"
test -x "$extracted_package/packaging/github-release-download.py"
test -f "$extracted_package/packaging/systemd/homekhelper-luks-boot@.service"
test -f "$extracted_package/packaging/systemd/homekhelper-installer-recovery.service"
grep --fixed-strings --quiet 'ExecStart=/usr/lib/homekhelper/recover-debian-install.sh --recover --boot-recover --skip-if-locked' \
    "$extracted_package/packaging/systemd/homekhelper-installer-recovery.service"
if grep --fixed-strings --quiet 'RestrictSUIDSGID=yes' \
    "$extracted_package/packaging/systemd/homekhelper-privileged.service"; then
    printf '%s\n' 'privileged helper must permit the OCI runtime to prepare container rootfs entries' >&2
    exit 1
fi
grep --fixed-strings --quiet \
    'ReadWritePaths=/var/lib/homekhelper-privileged/containers' \
    "$extracted_package/packaging/systemd/homekhelperd.service"
test -f "$extracted_package/LICENSE"
(
    cd -- "$extracted_package"
    sha256sum --check --strict ARTIFACTS.sha256 >/dev/null
)

mkdir -- "$temporary_directory/verified"
chmod 0700 "$temporary_directory/verified"
readonly verified_package=$(verify_archive "$temporary_directory/first.tar" "$temporary_directory/verified")
test -x "$verified_package/packaging/install-debian.sh"
cmp --silent "$verified_package/ARTIFACTS.sha256" \
    "$extracted_package/ARTIFACTS.sha256"
cp -- "$temporary_directory/first.tar" "$temporary_directory/tampered.tar"
printf x >> "$temporary_directory/tampered.tar"
mkdir -- "$temporary_directory/verified-tampered"
chmod 0700 "$temporary_directory/verified-tampered"
if "$extracted_package/packaging/verify-release.sh" \
    "$temporary_directory/tampered.tar" "$(sha256sum "$temporary_directory/first.tar" | cut -d ' ' -f1)" \
    "$temporary_directory/verified-tampered" >/dev/null 2>&1; then
    printf '%s\n' 'verified extraction accepted a package with a mismatching GitHub digest' >&2
    exit 1
fi
[[ -z $(find "$temporary_directory/verified-tampered" -mindepth 1 -maxdepth 1 -print -quit) ]]

# A trusted but malformed package that fails post-extraction artifact checks leaves no partial
# tree in the caller's private staging destination.
mkdir -- "$temporary_directory/bad-inventory-source" "$temporary_directory/bad-inventory-destination"
chmod 0700 "$temporary_directory/bad-inventory-source" "$temporary_directory/bad-inventory-destination"
cp -a -- "$extracted_package" "$temporary_directory/bad-inventory-source/"
printf '%s\n' 'changed payload' >> \
    "$temporary_directory/bad-inventory-source/homekhelper-1.2.3-linux-x86_64/artifacts/corec"
tar --create --file "$temporary_directory/bad-inventory.tar" \
    --directory "$temporary_directory/bad-inventory-source" homekhelper-1.2.3-linux-x86_64
if verify_archive "$temporary_directory/bad-inventory.tar" \
    "$temporary_directory/bad-inventory-destination" >/dev/null 2>&1; then
    printf '%s\n' 'verified extraction accepted an artifact inconsistent with its inventory' >&2
    exit 1
fi
[[ -z $(find "$temporary_directory/bad-inventory-destination" -mindepth 1 -maxdepth 1 -print -quit) ]]

# The default Linux package contains only the flat Core-WASM runtime. The isolated Wasmtime
# component worker and its socket/service units are included only when a feature build supplies
# the executable artifact.
readonly legacy_artifact_directory="$temporary_directory/legacy-artifacts"
readonly legacy_extraction_directory="$temporary_directory/legacy-extracted"
mkdir -- "$legacy_artifact_directory" "$legacy_extraction_directory"
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    install -m 0755 -- /bin/true "$legacy_artifact_directory/$binary"
done
"$fixture/tools/release_package.sh" "$legacy_artifact_directory" 1.2.3 linux-x86_64 \
    "$temporary_directory/legacy.tar"
tar --extract --file "$temporary_directory/legacy.tar" --directory "$legacy_extraction_directory"
readonly legacy_package="$legacy_extraction_directory/homekhelper-1.2.3-linux-x86_64"
[[ ! -e $legacy_package/artifacts/homekhelper-wasm-component-worker \
    && ! -e $legacy_package/packaging/systemd/homekhelper-wasm-component-worker.service \
    && ! -e $legacy_package/packaging/systemd/homekhelper-wasm-component-worker.socket ]]
[[ $(wc -l < "$legacy_package/ARTIFACTS.sha256") -eq 7 ]]
mkdir -- "$temporary_directory/legacy-verified"
chmod 0700 "$temporary_directory/legacy-verified"
verify_archive "$temporary_directory/legacy.tar" "$temporary_directory/legacy-verified" \
    "$legacy_package/packaging/verify-release.sh" >/dev/null

# A worker executable, its service unit and its activation socket form one installable feature.
mkdir -- "$temporary_directory/incomplete-source" "$temporary_directory/incomplete-destination"
chmod 0700 "$temporary_directory/incomplete-source" "$temporary_directory/incomplete-destination"
cp -a -- "$extracted_package" "$temporary_directory/incomplete-source/"
rm -- "$temporary_directory/incomplete-source/homekhelper-1.2.3-linux-x86_64/packaging/systemd/homekhelper-wasm-component-worker.socket"
tar --create --file "$temporary_directory/incomplete-worker.tar" \
    --directory "$temporary_directory/incomplete-source" homekhelper-1.2.3-linux-x86_64
if verify_archive "$temporary_directory/incomplete-worker.tar" \
    "$temporary_directory/incomplete-destination" >/dev/null 2>&1; then
    printf '%s\n' 'verified release accepted an incomplete component worker feature set' >&2
    exit 1
fi

# An archive with a matching expected digest must not extract links or special files.
mkdir -- "$temporary_directory/unsafe-source" "$temporary_directory/unsafe-destination"
chmod 0700 "$temporary_directory/unsafe-source" "$temporary_directory/unsafe-destination"
cp -a -- "$extracted_package" "$temporary_directory/unsafe-source/"
ln -s /etc/passwd "$temporary_directory/unsafe-source/homekhelper-1.2.3-linux-x86_64/packaging/unsafe-link"
tar --create --file "$temporary_directory/unsafe.tar" \
    --directory "$temporary_directory/unsafe-source" homekhelper-1.2.3-linux-x86_64
if verify_archive "$temporary_directory/unsafe.tar" \
    "$temporary_directory/unsafe-destination" >/dev/null 2>&1; then
    printf '%s\n' 'verified extraction accepted a release package containing a symlink' >&2
    exit 1
fi
[[ -z $(find "$temporary_directory/unsafe-destination" -mindepth 1 -maxdepth 1 -print -quit) ]]

# Reject tar names before using them as Bash associative keys (including shell metacharacters).
rm -- "$temporary_directory/unsafe-source/homekhelper-1.2.3-linux-x86_64/packaging/unsafe-link"
readonly malicious_name='$(printf x)'
touch -- "$temporary_directory/unsafe-source/homekhelper-1.2.3-linux-x86_64/$malicious_name"
tar --create --file "$temporary_directory/malicious-name.tar" \
    --directory "$temporary_directory/unsafe-source" homekhelper-1.2.3-linux-x86_64
mkdir -- "$temporary_directory/malicious-name-destination"
chmod 0700 "$temporary_directory/malicious-name-destination"
if verify_archive "$temporary_directory/malicious-name.tar" \
    "$temporary_directory/malicious-name-destination" >/dev/null 2>&1; then
    printf '%s\n' 'verified extraction accepted a shell-metacharacter archive path' >&2
    exit 1
fi
[[ -z $(find "$temporary_directory/malicious-name-destination" -mindepth 1 -maxdepth 1 -print -quit) ]]

touch -- "$fixture/untracked-change"
if "$fixture/tools/release_package.sh" "$artifact_directory" 1.2.3 linux-x86_64 \
    "$temporary_directory/dirty.tar" >/dev/null 2>&1; then
    printf '%s\n' 'release packaging accepted an untracked source change' >&2
    exit 1
fi
[[ ! -e $temporary_directory/dirty.tar ]]
rm -- "$fixture/untracked-change"

if "$fixture/tools/release_package.sh" "$artifact_directory" 1.2.3 macos-x86_64 \
    "$temporary_directory/wrong-target.tar" >/dev/null 2>&1; then
    printf '%s\n' 'release packaging accepted ELF artifacts for a macOS target' >&2
    exit 1
fi
[[ ! -e $temporary_directory/wrong-target.tar ]]
printf '%s\n' 'tagged clean release packaging, deterministic archive, checksums and mismatch rejection passed.'
