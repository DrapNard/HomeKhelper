#!/usr/bin/env bash
# Exercise candidate packaging/signature flow with stub binaries and a fake Cargo command.
set -Eeuo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-candidate-test.XXXXXXXX")
readonly fixture="$temporary_root/fixture"
readonly output="$temporary_root/candidate"
readonly stubs="$temporary_root/stubs"
trap 'rm -rf -- "$temporary_root"' EXIT
mkdir -p -- "$fixture/tools" "$fixture/target/debug" \
    "$fixture/target/release" "$output" "$stubs"
cp -- "$source_root/tools/candidate_artifact.sh" \
    "$source_root/tools/reproducible_archive.sh" \
    "$source_root/tools/release_attest.sh" \
    "$source_root/tools/installed_diagnostics.sh" "$fixture/tools/"
cp -a -- "$source_root/packaging" "$fixture/packaging"
cp -- "$source_root/LICENSE" "$fixture/"
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    install -m 0755 -- /bin/true "$fixture/target/debug/$binary"
done
# The fake Cargo release build must produce this; a stale prebuilt artifact would hide omissions.
cat > "$stubs/cargo" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ ${CARGO_BUILD_JOBS:-} == 1 ]]
case "$*" in
    'build --workspace --locked --jobs 1') ;;
    'build --release --locked --jobs 1 -p homekhelperd')
        install -m 0755 -- /bin/true "$CARGO_TARGET_DIR/release/homekhelperd"
        ;;
    *) exit 1 ;;
esac
STUB
chmod 0755 "$stubs/cargo"
git -C "$fixture" init -q
git -C "$fixture" config user.name CandidateFixture
git -C "$fixture" config user.email candidate-fixture@example.invalid
git -C "$fixture" add LICENSE tools packaging target
git -C "$fixture" commit -qm 'candidate fixture'
printf '%s\n' ' M packaging/install-debian.sh' > "$output/worktree.txt"

PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" CARGO_BUILD_JOBS=1 \
    "$fixture/tools/candidate_artifact.sh" create "$output"
test ! -e "$output/.candidate-signing-key.pem"
cp -- "$output/worktree.txt" "$temporary_root/worktree.backup"
printf '%s\n' 'tampered worktree inventory' >> "$output/worktree.txt"
if PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" \
    "$fixture/tools/candidate_artifact.sh" verify "$output" >/dev/null 2>&1; then
    printf '%s\n' 'candidate verification accepted a changed worktree inventory' >&2
    exit 1
fi
mv -- "$temporary_root/worktree.backup" "$output/worktree.txt"
candidate_archive="$output/candidate-artifact.tar"
tar --list --file "$candidate_archive" > "$temporary_root/archive.list"
mkdir -- "$temporary_root/extracted"
tar --extract --file "$candidate_archive" --directory "$temporary_root/extracted"
(
    cd -- "$temporary_root/extracted"
    sha256sum --check --strict "$output/artifacts.sha256"
)
grep -Fxq 'LICENSE' "$temporary_root/archive.list"
grep -Fxq 'packaging/homekhelper-release-attest.sh' "$temporary_root/archive.list"
grep -Fxq 'packaging/homekhelper-diagnostics.sh' "$temporary_root/archive.list"
grep -Fxq 'packaging/homekhelper-reproducible-archive.sh' "$temporary_root/archive.list"
grep -Fxq 'packaging/release-inputs.sh' "$temporary_root/archive.list"
for payload in \
    packaging/install-debian.sh \
    packaging/install-verified-debian.sh \
    packaging/recover-debian-install.sh \
    packaging/verify-release.sh \
    packaging/systemd/homekhelperd.service \
    packaging/systemd/homekhelper-privileged.service \
    packaging/systemd/homekhelper-luks-boot@.service; do
    [[ -f $temporary_root/extracted/$payload && ! -L $temporary_root/extracted/$payload ]] \
        || { printf 'signed candidate omitted required install/recovery input: %s\n' "$payload" >&2; exit 1; }
    cmp --silent -- "$fixture/$payload" "$temporary_root/extracted/$payload" \
        || { printf 'signed candidate changed required install/recovery input: %s\n' "$payload" >&2; exit 1; }
done
cmp --silent -- "$fixture/tools/installed_diagnostics.sh" \
    "$temporary_root/extracted/packaging/homekhelper-diagnostics.sh" \
    || { printf '%s\n' 'signed candidate diagnostics differ from the release source' >&2; exit 1; }
readonly install_vm_script="$source_root/tools/install_vm_e2e.sh"
grep -Fq 'signed_candidate_mode=true' "$install_vm_script" \
    || { printf '%s\n' 'VM installer does not mark its signed-candidate path' >&2; exit 1; }
candidate_override_block=$(sed -n \
    '/^if \[\[ \$signed_candidate_mode != true \]\]; then$/,/^fi$/p' "$install_vm_script")
[[ -n $candidate_override_block ]] \
    || { printf '%s\n' 'VM installer does not isolate worktree packaging overrides' >&2; exit 1; }
for override in \
    'install --mode 0755 tools/installed_diagnostics.sh' \
    'install --mode 0755 tools/release_attest.sh' \
    'install --mode 0755 packaging/verify-release.sh' \
    'install --mode 0755 packaging/install-verified-debian.sh'; do
    grep -Fq -- "$override" <<<"$candidate_override_block" \
        || { printf 'worktree package override is not restricted to source-build mode: %s\n' "$override" >&2; exit 1; }
done
for payload in \
    packaging/install-debian.sh \
    packaging/install-verified-debian.sh \
    packaging/recover-debian-install.sh \
    packaging/homekhelper-diagnostics.sh; do
    [[ $(stat --format=%a "$temporary_root/extracted/$payload") == 755 ]] \
        || { printf 'signed candidate executable mode is wrong: %s\n' "$payload" >&2; exit 1; }
done
for payload in \
    packaging/systemd/homekhelperd.service \
    packaging/systemd/homekhelper-privileged.service \
    packaging/systemd/homekhelper-luks-boot@.service; do
    [[ $(stat --format=%a "$temporary_root/extracted/$payload") == 644 ]] \
        || { printf 'signed candidate systemd unit mode is wrong: %s\n' "$payload" >&2; exit 1; }
done
[[ -f $output/candidate-artifact.pub.pem && -f $output/candidate-artifact.sig ]]
mv -- "$fixture/target" "$fixture/target-unavailable"
PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" \
    "$fixture/tools/candidate_artifact.sh" verify "$output"
mv -- "$fixture/target-unavailable" "$fixture/target"

cp -- "$candidate_archive" "$temporary_root/tampered.tar"
printf x >> "$temporary_root/tampered.tar"
mv -- "$temporary_root/tampered.tar" "$candidate_archive"
# An attacker can rewrite the adjacent checksum file, but cannot update the signed manifest.
(
    cd -- "$output"
    sha256sum candidate-artifact.tar > candidate-package.sha256
)
if PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" \
    "$fixture/tools/candidate_artifact.sh" verify "$output" >/dev/null 2>&1; then
    printf '%s\n' 'candidate verification accepted an archive whose rewritten checksum was not signed' >&2
    exit 1
fi
printf '%s\n' 'candidate builder used one-job Cargo, signed current package inputs, omitted private-key evidence and rejected tampering.'
