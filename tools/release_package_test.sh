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
    "$artifact_directory" "$extraction_directory" "$temporary_directory/trust"
if "$root_directory/packaging/install-from-url.sh" \
    --base-url http://releases.example.invalid/v1.2.3 \
    --version 1.2.3 --trust-directory "$temporary_directory/trust" \
    > "$temporary_directory/insecure-url.out" 2> "$temporary_directory/insecure-url.err"; then
    printf '%s\n' 'online installer accepted an insecure HTTP release URL' >&2
    exit 1
fi
grep --fixed-strings --quiet 'base URL must be an HTTPS URL' \
    "$temporary_directory/insecure-url.err"
python3 "$root_directory/tools/install_from_url_test.py"
cp -- "$root_directory/tools/release_package.sh" "$fixture/tools/"
cp -- "$root_directory/tools/reproducible_archive.sh" "$fixture/tools/"
cp -- "$root_directory/tools/release_attest.sh" "$fixture/tools/"
cp -- "$root_directory/tools/installed_diagnostics.sh" "$fixture/tools/"
cp -- "$root_directory/LICENSE" "$fixture/"
cp -- "$root_directory/packaging/install-debian.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/install-fedora.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/install-verified-debian.sh" "$fixture/packaging/"
cp -- "$root_directory/packaging/install-from-url.sh" "$fixture/packaging/"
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
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd \
    homekhelper-wasm-component-worker homectl corec; do
    install -m 0755 -- /bin/true "$artifact_directory/$binary"
done

git -C "$fixture" init -q
git -C "$fixture" config user.name 'Release Package Test'
git -C "$fixture" config user.email 'release-package-test@example.invalid'
git -C "$fixture" add LICENSE tools packaging
git -C "$fixture" commit -qm 'fixture release source'
git -C "$fixture" tag -a v1.2.3 -m 'HomeKhelper v1.2.3'

"$fixture/tools/release_package.sh" "$artifact_directory" 1.2.3 linux-x86_64 \
    "$temporary_directory/first.tar"
"$fixture/tools/release_package.sh" "$artifact_directory" 1.2.3 linux-x86_64 \
    "$temporary_directory/second.tar"
cmp --silent -- "$temporary_directory/first.tar" "$temporary_directory/second.tar"
tar --extract --file "$temporary_directory/first.tar" --directory "$extraction_directory"
readonly extracted_package="$extraction_directory/homekhelper-1.2.3-linux-x86_64"
grep -Fxq 'target linux-x86_64' "$extracted_package/RELEASE-METADATA.txt"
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
test -x "$extracted_package/packaging/homekhelper-release-attest.sh"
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

openssl genpkey -algorithm ED25519 -out "$temporary_directory/release-key.pem"
chmod 0600 "$temporary_directory/release-key.pem"
openssl pkey -in "$temporary_directory/release-key.pem" -pubout \
    -out "$temporary_directory/release-key.pub.pem"
"$fixture/tools/release_attest.sh" trust-add "$temporary_directory/release-key.pub.pem" \
    release-test "$temporary_directory/trust" \
    "$("$fixture/tools/release_attest.sh" fingerprint "$temporary_directory/release-key.pub.pem")"
readonly commit=$(git -C "$fixture" rev-parse HEAD)
"$fixture/tools/release_attest.sh" sign "$temporary_directory/first.tar" \
    "$temporary_directory/release.manifest" "$temporary_directory/release.sig" \
    "$temporary_directory/release-key.pem" release-test 1.2.3 linux-x86_64 "$commit"
"$fixture/tools/release_attest.sh" verify "$temporary_directory/first.tar" \
    "$temporary_directory/release.manifest" "$temporary_directory/release.sig" \
    "$temporary_directory/trust" >/dev/null
mkdir -- "$temporary_directory/verified"
chmod 0700 "$temporary_directory/verified"
readonly verified_package=$("$extracted_package/packaging/verify-release.sh" \
    "$temporary_directory/first.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/trust" \
    "$temporary_directory/verified")
test -x "$verified_package/packaging/install-debian.sh"
cmp --silent "$verified_package/ARTIFACTS.sha256" \
    "$extracted_package/ARTIFACTS.sha256"
cp -- "$temporary_directory/first.tar" "$temporary_directory/tampered.tar"
printf x >> "$temporary_directory/tampered.tar"
if "$fixture/tools/release_attest.sh" verify "$temporary_directory/tampered.tar" \
    "$temporary_directory/release.manifest" "$temporary_directory/release.sig" \
    "$temporary_directory/trust" >/dev/null 2>&1; then
    printf '%s\n' 'signed release bundle verification accepted a tampered package' >&2
    exit 1
fi
mkdir -- "$temporary_directory/verified-tampered"
chmod 0700 "$temporary_directory/verified-tampered"
if "$extracted_package/packaging/verify-release.sh" \
    "$temporary_directory/tampered.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/trust" \
    "$temporary_directory/verified-tampered" >/dev/null 2>&1; then
    printf '%s\n' 'verified extraction accepted a package with an invalid signature' >&2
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
"$fixture/tools/release_attest.sh" sign "$temporary_directory/bad-inventory.tar" \
    "$temporary_directory/bad-inventory.manifest" "$temporary_directory/bad-inventory.sig" \
    "$temporary_directory/release-key.pem" release-test 1.2.3 linux-x86_64 "$commit"
if "$extracted_package/packaging/verify-release.sh" \
    "$temporary_directory/bad-inventory.tar" "$temporary_directory/bad-inventory.manifest" \
    "$temporary_directory/bad-inventory.sig" "$temporary_directory/trust" \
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
"$fixture/tools/release_attest.sh" sign "$temporary_directory/legacy.tar" \
    "$temporary_directory/legacy.manifest" "$temporary_directory/legacy.sig" \
    "$temporary_directory/release-key.pem" release-test 1.2.3 linux-x86_64 "$commit"
mkdir -- "$temporary_directory/legacy-verified"
chmod 0700 "$temporary_directory/legacy-verified"
"$legacy_package/packaging/verify-release.sh" \
    "$temporary_directory/legacy.tar" "$temporary_directory/legacy.manifest" \
    "$temporary_directory/legacy.sig" "$temporary_directory/trust" \
    "$temporary_directory/legacy-verified" >/dev/null

# A worker executable, its service unit and its activation socket form one installable feature.
mkdir -- "$temporary_directory/incomplete-source" "$temporary_directory/incomplete-destination"
chmod 0700 "$temporary_directory/incomplete-source" "$temporary_directory/incomplete-destination"
cp -a -- "$extracted_package" "$temporary_directory/incomplete-source/"
rm -- "$temporary_directory/incomplete-source/homekhelper-1.2.3-linux-x86_64/packaging/systemd/homekhelper-wasm-component-worker.socket"
tar --create --file "$temporary_directory/incomplete-worker.tar" \
    --directory "$temporary_directory/incomplete-source" homekhelper-1.2.3-linux-x86_64
"$fixture/tools/release_attest.sh" sign "$temporary_directory/incomplete-worker.tar" \
    "$temporary_directory/incomplete-worker.manifest" "$temporary_directory/incomplete-worker.sig" \
    "$temporary_directory/release-key.pem" release-test 1.2.3 linux-x86_64 "$commit"
if "$extracted_package/packaging/verify-release.sh" \
    "$temporary_directory/incomplete-worker.tar" "$temporary_directory/incomplete-worker.manifest" \
    "$temporary_directory/incomplete-worker.sig" "$temporary_directory/trust" \
    "$temporary_directory/incomplete-destination" >/dev/null 2>&1; then
    printf '%s\n' 'verified release accepted an incomplete component worker feature set' >&2
    exit 1
fi

# Even an archive signed by a trusted test key must not extract links or special files.
mkdir -- "$temporary_directory/unsafe-source" "$temporary_directory/unsafe-destination"
chmod 0700 "$temporary_directory/unsafe-source" "$temporary_directory/unsafe-destination"
cp -a -- "$extracted_package" "$temporary_directory/unsafe-source/"
ln -s /etc/passwd "$temporary_directory/unsafe-source/homekhelper-1.2.3-linux-x86_64/packaging/unsafe-link"
tar --create --file "$temporary_directory/unsafe.tar" \
    --directory "$temporary_directory/unsafe-source" homekhelper-1.2.3-linux-x86_64
"$fixture/tools/release_attest.sh" sign "$temporary_directory/unsafe.tar" \
    "$temporary_directory/unsafe.manifest" "$temporary_directory/unsafe.sig" \
    "$temporary_directory/release-key.pem" release-test 1.2.3 linux-x86_64 "$commit"
if "$extracted_package/packaging/verify-release.sh" \
    "$temporary_directory/unsafe.tar" "$temporary_directory/unsafe.manifest" \
    "$temporary_directory/unsafe.sig" "$temporary_directory/trust" \
    "$temporary_directory/unsafe-destination" >/dev/null 2>&1; then
    printf '%s\n' 'verified extraction accepted a signed package containing a symlink' >&2
    exit 1
fi
[[ -z $(find "$temporary_directory/unsafe-destination" -mindepth 1 -maxdepth 1 -print -quit) ]]

# Reject tar names before using them as Bash associative keys (including shell metacharacters).
rm -- "$temporary_directory/unsafe-source/homekhelper-1.2.3-linux-x86_64/packaging/unsafe-link"
readonly malicious_name='$(printf x)'
touch -- "$temporary_directory/unsafe-source/homekhelper-1.2.3-linux-x86_64/$malicious_name"
tar --create --file "$temporary_directory/malicious-name.tar" \
    --directory "$temporary_directory/unsafe-source" homekhelper-1.2.3-linux-x86_64
"$fixture/tools/release_attest.sh" sign "$temporary_directory/malicious-name.tar" \
    "$temporary_directory/malicious-name.manifest" "$temporary_directory/malicious-name.sig" \
    "$temporary_directory/release-key.pem" release-test 1.2.3 linux-x86_64 "$commit"
mkdir -- "$temporary_directory/malicious-name-destination"
chmod 0700 "$temporary_directory/malicious-name-destination"
if "$extracted_package/packaging/verify-release.sh" \
    "$temporary_directory/malicious-name.tar" "$temporary_directory/malicious-name.manifest" \
    "$temporary_directory/malicious-name.sig" "$temporary_directory/trust" \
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
