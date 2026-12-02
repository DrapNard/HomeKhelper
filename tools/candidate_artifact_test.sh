#!/usr/bin/env bash
# Exercise candidate packaging and hash-manifest flow with stub binaries and fake Cargo.
set -Eeuo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly temporary_root=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-candidate-test.XXXXXXXX")
readonly fixture="$temporary_root/fixture"
readonly output="$temporary_root/candidate"
readonly stubs="$temporary_root/stubs"
trap 'rm -rf -- "$temporary_root"' EXIT
for script in candidate_artifact.sh generation_vm_e2e.sh install_vm_e2e.sh \
    verified_install_vm_e2e.sh verified_install_candidate_vm_e2e.sh; do
    grep -Fq '${TMPDIR:-/var/tmp}' "$source_root/tools/$script" || {
        printf 'candidate/install harness does not default temporary artifacts to /var/tmp: %s\n' \
            "$script" >&2
        exit 1
    }
done
grep -Fq '"$root_directory"/*|/tmp/*|/var/tmp/*)' \
    "$source_root/tools/verified_install_candidate_vm_e2e.sh" || {
    printf '%s\n' 'verified candidate harness rejects a CARGO_TARGET_DIR under /var/tmp' >&2
    exit 1
}
mkdir -p -- "$fixture/tools" "$fixture/target/debug" \
    "$fixture/target/release" "$fixture/web" "$output" "$stubs"
cp -- "$source_root/tools/candidate_artifact.sh" \
    "$source_root/tools/create_core_payload_manifest.py" \
    "$source_root/tools/reproducible_archive.sh" \
    "$source_root/tools/installed_diagnostics.sh" "$fixture/tools/"
cp -a -- "$source_root/packaging" "$fixture/packaging"
cp -- "$source_root/LICENSE" "$fixture/"
printf '%s\n' '/target/' > "$fixture/.gitignore"
for asset in index.html app.js style.css favicon.svg; do
    printf 'candidate fixture %s\n' "$asset" > "$fixture/web/$asset"
done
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
        if [[ ${HOMEKHELPER_CANDIDATE_TEST_MUTATE_SOURCE:-0} == 1 ]]; then
            printf '%s\n' 'mutated while cargo was running' \
                >> "$HOMEKHELPER_CANDIDATE_TEST_SOURCE/packaging/install-debian.sh"
        fi
        ;;
    *) exit 1 ;;
esac
STUB
chmod 0755 "$stubs/cargo"
git -C "$fixture" init -q
git -C "$fixture" config user.name CandidateFixture
git -C "$fixture" config user.email candidate-fixture@example.invalid
git -C "$fixture" add .gitignore LICENSE tools packaging web
git -C "$fixture" add -f target/debug
git -C "$fixture" commit -qm 'candidate fixture'
printf '\n# dirty-source fixture\n' >> "$fixture/packaging/install-debian.sh"
printf '%s\n' 'untracked build input fixture' > "$fixture/tools/untracked-build-input.txt"
printf '%s\n' 'tracked before candidate generation' > "$fixture/tools/deleted-build-input.txt"
git -C "$fixture" add tools/deleted-build-input.txt
git -C "$fixture" commit -qm 'add candidate inventory fixture'
rm -- "$fixture/tools/deleted-build-input.txt"
git -C "$fixture" status --porcelain=v1 --untracked-files=all > "$output/worktree.txt"

readonly stale_output="$temporary_root/stale-candidate"
mkdir -- "$stale_output"
printf '%s\n' ' M a-file-that-is-not-in-this-checkout' > "$stale_output/worktree.txt"
if PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" CARGO_BUILD_JOBS=1 \
    "$fixture/tools/candidate_artifact.sh" create "$stale_output" \
    > "$temporary_root/stale-inventory.log" 2>&1; then
    printf '%s\n' 'candidate builder accepted a worktree inventory from a different source state' >&2
    exit 1
fi
grep -Fq 'candidate worktree inventory does not match this checkout' \
    "$temporary_root/stale-inventory.log"
test ! -e "$stale_output/candidate-artifact.tar"

PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" CARGO_BUILD_JOBS=1 \
    "$fixture/tools/candidate_artifact.sh" create "$output"
test ! -e "$output/candidate-artifact.sig"
test ! -e "$output/candidate-artifact.pub.pem"
grep -Fxq 'format homekhelper-candidate-v2' "$output/candidate-artifact.manifest"
grep -Fxq 'format homekhelper-worktree-inventory-v1' "$output/worktree.txt"
grep -Fxq 'file 7061636b6167696e672f696e7374616c6c2d64656269616e2e7368 0755' \
    <(sed -E 's/ [0-9a-f]{64}$//' "$output/worktree.txt")
grep -Fxq 'file 746f6f6c732f756e747261636b65642d6275696c642d696e7075742e747874 0644' \
    <(sed -E 's/ [0-9a-f]{64}$//' "$output/worktree.txt")
grep -Fxq 'deleted 746f6f6c732f64656c657465642d6275696c642d696e7075742e747874 - -' \
    "$output/worktree.txt"
candidate_sha256=$(cut -d ' ' -f 1 "$output/candidate-package.sha256")
wrong_candidate_sha256=$(printf '%064d' 0)
if HOMEKHELPER_RUN_GENERATION_VM_E2E=1 \
    HOMEKHELPER_SIGNED_CANDIDATE_DIR="$output" \
    HOMEKHELPER_CANDIDATE_SHA256="$wrong_candidate_sha256" \
    bash "$source_root/tools/generation_vm_e2e.sh" > "$temporary_root/wrong-digest.log" 2>&1; then
    printf '%s\n' 'generation gate accepted a candidate digest that differs from the release record' >&2
    exit 1
fi
grep -Fq 'candidate digest does not match the release record' "$temporary_root/wrong-digest.log"
if HOMEKHELPER_RUN_GENERATION_VM_E2E=1 \
    HOMEKHELPER_SIGNED_CANDIDATE_DIR="$output" \
    HOMEKHELPER_CANDIDATE_SHA256="$candidate_sha256" \
    bash "$source_root/tools/generation_vm_e2e.sh" > "$temporary_root/missing-vm.log" 2>&1; then
    printf '%s\n' 'generation gate unexpectedly continued without a disposable VM' >&2
    exit 1
fi
grep -Fq 'HOMEKHELPER_VM_ROOT' "$temporary_root/missing-vm.log"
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
for asset in web/index.html web/app.js web/style.css web/favicon.svg; do
    grep -Fxq "$asset" "$temporary_root/archive.list"
    cmp --silent "$fixture/$asset" "$temporary_root/extracted/$asset"
done
grep -Fxq 'packaging/github-release-download.py' "$temporary_root/archive.list"
grep -Fxq 'packaging/homekhelper-diagnostics.sh' "$temporary_root/archive.list"
grep -Fxq 'packaging/homekhelper-reproducible-archive.sh' "$temporary_root/archive.list"
grep -Fxq 'packaging/create_core_payload_manifest.py' "$temporary_root/archive.list"
grep -Fxq 'packaging/release-inputs.sh' "$temporary_root/archive.list"
cmp --silent "$fixture/tools/create_core_payload_manifest.py" \
    "$temporary_root/extracted/packaging/create_core_payload_manifest.py"
for payload in \
    packaging/install-debian.sh \
    packaging/install-fedora.sh \
    packaging/install-verified-debian.sh \
    packaging/recover-debian-install.sh \
    packaging/verify-release.sh \
    packaging/systemd/homekhelperd.service \
    packaging/systemd/homekhelper-privileged.service \
    packaging/systemd/homekhelper-luks-boot@.service; do
    [[ -f $temporary_root/extracted/$payload && ! -L $temporary_root/extracted/$payload ]] \
        || { printf 'candidate omitted required install/recovery input: %s\n' "$payload" >&2; exit 1; }
    cmp --silent -- "$fixture/$payload" "$temporary_root/extracted/$payload" \
        || { printf 'candidate changed required install/recovery input: %s\n' "$payload" >&2; exit 1; }
done
cmp --silent -- "$fixture/tools/installed_diagnostics.sh" \
    "$temporary_root/extracted/packaging/homekhelper-diagnostics.sh" \
    || { printf '%s\n' 'candidate diagnostics differ from the release source' >&2; exit 1; }
readonly install_vm_script="$source_root/tools/install_vm_e2e.sh"
grep -Fq 'signed_candidate_mode=true' "$install_vm_script" \
    || { printf '%s\n' 'VM installer does not mark its verified-candidate path' >&2; exit 1; }
candidate_override_block=$(sed -n \
    '/^if \[\[ \$signed_candidate_mode != true \]\]; then$/,/^fi$/p' "$install_vm_script")
[[ -n $candidate_override_block ]] \
    || { printf '%s\n' 'VM installer does not isolate worktree packaging overrides' >&2; exit 1; }
for override in \
    'install --mode 0755 tools/installed_diagnostics.sh' \
    'install --mode 0755 packaging/verify-release.sh' \
    'install --mode 0755 packaging/install-verified-debian.sh'; do
    grep -Fq -- "$override" <<<"$candidate_override_block" \
        || { printf 'worktree package override is not restricted to source-build mode: %s\n' "$override" >&2; exit 1; }
done
for payload in \
    packaging/install-debian.sh \
    packaging/install-fedora.sh \
    packaging/install-verified-debian.sh \
    packaging/recover-debian-install.sh \
    packaging/homekhelper-diagnostics.sh; do
    [[ $(stat --format=%a "$temporary_root/extracted/$payload") == 755 ]] \
        || { printf 'candidate executable mode is wrong: %s\n' "$payload" >&2; exit 1; }
done
for payload in \
    packaging/systemd/homekhelperd.service \
    packaging/systemd/homekhelper-privileged.service \
    packaging/systemd/homekhelper-luks-boot@.service; do
    [[ $(stat --format=%a "$temporary_root/extracted/$payload") == 644 ]] \
        || { printf 'candidate systemd unit mode is wrong: %s\n' "$payload" >&2; exit 1; }
done
mv -- "$fixture/target" "$fixture/target-unavailable"
PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" \
    "$fixture/tools/candidate_artifact.sh" verify "$output"
mv -- "$fixture/target-unavailable" "$fixture/target"

cp -- "$candidate_archive" "$temporary_root/tampered.tar"
printf x >> "$temporary_root/tampered.tar"
mv -- "$temporary_root/tampered.tar" "$candidate_archive"
# Rewriting only the adjacent checksum cannot override the package digest in the manifest.
(
    cd -- "$output"
    sha256sum candidate-artifact.tar > candidate-package.sha256
)
if PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" \
    "$fixture/tools/candidate_artifact.sh" verify "$output" >/dev/null 2>&1; then
    printf '%s\n' 'candidate verification accepted an archive whose rewritten checksum was not bound by the manifest' >&2
    exit 1
fi
readonly mutation_output="$temporary_root/mutated-source-candidate"
mkdir -- "$mutation_output"
if HOMEKHELPER_CANDIDATE_TEST_MUTATE_SOURCE=1 \
    HOMEKHELPER_CANDIDATE_TEST_SOURCE="$fixture" \
    PATH="$stubs:$PATH" CARGO_TARGET_DIR="$fixture/target" CARGO_BUILD_JOBS=1 \
    "$fixture/tools/candidate_artifact.sh" create "$mutation_output" \
    > "$temporary_root/mutated-source.log" 2>&1; then
    printf '%s\n' 'candidate builder accepted source mutation during Cargo build' >&2
    exit 1
fi
grep -Fq 'source checkout changed while building the candidate' \
    "$temporary_root/mutated-source.log"
test ! -e "$mutation_output/candidate-artifact.tar"
printf '%s\n' 'candidate builder covered changed, deleted and untracked inputs; rejected build-time mutation and archive tampering; and emitted no signing keys or signatures.'
