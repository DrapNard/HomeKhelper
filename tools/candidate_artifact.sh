#!/usr/bin/env bash
# Build and attest the exact runtime/package inputs used by the Linux acceptance matrix.
set -euo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly target_directory=$(realpath --canonicalize-missing -- "${CARGO_TARGET_DIR:-$root_directory/target}")
readonly command_name=${1:-}
readonly output_directory=${2:-}
readonly build_component_worker=${HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER:-0}

usage() {
    printf 'usage: %s create|verify RECORD_DIRECTORY\n' "$0" >&2
    exit 2
}

write_worktree_inventory() {
    local repository=$1
    local inventory_path=$2

    python3 - "$repository" "$inventory_path" <<'PY'
import hashlib
import os
import pathlib
import stat
import subprocess
import sys

repository = pathlib.Path(sys.argv[1])
output = pathlib.Path(sys.argv[2])

def git_bytes(*args):
    return subprocess.run(
        ["git", "-C", str(repository), *args],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout

head = git_bytes("rev-parse", "HEAD").decode("ascii").strip()
status = git_bytes("status", "--porcelain=v1", "-z", "--untracked-files=all")
changed = set(git_bytes("diff", "--no-renames", "--name-only", "-z", "HEAD").split(b"\0"))
changed.discard(b"")
untracked = set(git_bytes("ls-files", "--others", "--exclude-standard", "-z").split(b"\0"))
untracked.discard(b"")

records = []
for raw_path in sorted(changed | untracked):
    path = repository / os.fsdecode(raw_path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        records.append(("deleted", raw_path.hex(), "-", "-"))
        continue
    mode = format(stat.S_IMODE(info.st_mode), "04o")
    if stat.S_ISREG(info.st_mode):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        kind = "file"
    elif stat.S_ISLNK(info.st_mode):
        digest = hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
        kind = "symlink"
    else:
        raise SystemExit(f"candidate source inventory cannot record special path: {path}")
    records.append((kind, raw_path.hex(), mode, digest))

with output.open("w", encoding="ascii", newline="\n") as inventory:
    inventory.write("format homekhelper-worktree-inventory-v1\n")
    inventory.write(f"commit {head}\n")
    inventory.write(f"status-sha256 {hashlib.sha256(status).hexdigest()}\n")
    for kind, path_hex, mode, digest in records:
        inventory.write(f"{kind} {path_hex} {mode} {digest}\n")
PY
}

[[ -n $command_name && -n $output_directory ]] || usage
[[ $build_component_worker == 0 || $build_component_worker == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER must be 0 or 1' >&2
    exit 2
}
case "$command_name" in
    create)
        mkdir -p -- "$output_directory"
        for file in candidate-artifact.tar candidate-artifact.manifest \
            candidate-artifact.pub.pem candidate-artifact.sig artifacts.sha256 \
            candidate-package.sha256; do
            [[ ! -e $output_directory/$file ]] || {
                printf 'refusing to replace candidate evidence: %s\n' "$output_directory/$file" >&2
                exit 1
            }
        done

        readonly stage_directory=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-candidate.XXXXXXXX")
        readonly signing_key="$stage_directory/.candidate-signing-key.pem"
        cleanup() {
            rm -f -- "$signing_key"
            rm -rf -- "$stage_directory"
        }
        trap cleanup EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM

        readonly source_commit=$(git -C "$root_directory" rev-parse HEAD)
        write_worktree_inventory "$root_directory" "$stage_directory/worktree.before.txt"
        if [[ -e $output_directory/worktree.txt || -L $output_directory/worktree.txt ]]; then
            [[ -f $output_directory/worktree.txt && ! -L $output_directory/worktree.txt ]] || {
                printf '%s\n' 'refusing unsafe candidate worktree inventory input' >&2
                exit 1
            }
            git -C "$root_directory" status --porcelain=v1 --untracked-files=all \
                > "$stage_directory/worktree.legacy-status.txt"
            if ! cmp -s -- "$output_directory/worktree.txt" \
                    "$stage_directory/worktree.legacy-status.txt" \
                && ! cmp -s -- "$output_directory/worktree.txt" \
                    "$stage_directory/worktree.before.txt"; then
                printf '%s\n' 'candidate worktree inventory does not match this checkout' >&2
                exit 1
            fi
        fi
        install --mode 0600 -- "$stage_directory/worktree.before.txt" \
            "$output_directory/worktree.txt"

        (
            cd -- "$root_directory"
            cargo build --workspace --locked --jobs 1
            # The candidate bundles a release-mode daemon separately from the debug tools.
            # Build it here so a clean target directory can produce a complete candidate.
            cargo build --release --locked --jobs 1 -p homekhelperd
            if [[ $build_component_worker == 1 ]]; then
                cargo build --locked --jobs 1 -p homekhelper-wasm-component-worker \
                    --features worker --bin homekhelper-wasm-component-worker
            fi
        )

        write_worktree_inventory "$root_directory" "$stage_directory/worktree.after.txt"
        [[ $(git -C "$root_directory" rev-parse HEAD) == "$source_commit" ]] \
            && cmp -s -- "$stage_directory/worktree.before.txt" \
                "$stage_directory/worktree.after.txt" || {
                printf '%s\n' 'source checkout changed while building the signed candidate' >&2
                exit 1
            }

        mkdir -p -- "$stage_directory/target/debug" "$stage_directory/target/release"
        cp -- "$root_directory/LICENSE" "$stage_directory/LICENSE"
        cp -a -- "$root_directory/web" "$stage_directory/web"
        debug_binaries=(homekhelperd homekhelper-privileged homekhelper-webdav \
            homekhelper-generation-resolver homekhelper-buildd homectl corec)
        if [[ $build_component_worker == 1 ]]; then
            debug_binaries+=(homekhelper-wasm-component-worker)
        fi
        for binary in "${debug_binaries[@]}"; do
            install --mode 0755 "$target_directory/debug/$binary" \
                "$stage_directory/target/debug/$binary"
        done
        install --mode 0755 "$target_directory/release/homekhelperd" \
            "$stage_directory/target/release/homekhelperd"
        cp -a -- "$root_directory/packaging" "$stage_directory/packaging"
        install --mode 0755 "$root_directory/tools/release_attest.sh" \
            "$stage_directory/packaging/homekhelper-release-attest.sh"
        install --mode 0755 "$root_directory/tools/installed_diagnostics.sh" \
            "$stage_directory/packaging/homekhelper-diagnostics.sh"
        install --mode 0755 "$root_directory/tools/reproducible_archive.sh" \
            "$stage_directory/packaging/homekhelper-reproducible-archive.sh"
        if [[ $build_component_worker != 1 ]]; then
            rm -f -- \
                "$stage_directory/packaging/systemd/homekhelper-wasm-component-worker.service" \
                "$stage_directory/packaging/systemd/homekhelper-wasm-component-worker.socket"
        fi

        (
            artifact_paths=()
            for binary in "${debug_binaries[@]}"; do
                artifact_paths+=("target/debug/$binary")
            done
            artifact_paths+=("target/release/homekhelperd")
            cd -- "$stage_directory"
            sha256sum "${artifact_paths[@]}" \
                > "$output_directory/artifacts.sha256"
        )
        "$root_directory/tools/reproducible_archive.sh" \
            "$stage_directory" \
            "$output_directory/candidate-artifact.tar" \
            LICENSE packaging target/debug target/release web
        (
            cd -- "$output_directory"
            sha256sum candidate-artifact.tar > candidate-package.sha256
        )

        {
            printf 'format homekhelper-candidate-v1\n'
            printf 'commit %s\n' "$source_commit"
            printf 'worktree-inventory-sha256 '
            sha256sum "$output_directory/worktree.txt" | cut -d ' ' -f 1
            printf 'source-artifact-digests\n'
            cat "$output_directory/artifacts.sha256"
            printf 'signed-package-digest\n'
            cat "$output_directory/candidate-package.sha256"
        } > "$output_directory/candidate-artifact.manifest"

        openssl genpkey -algorithm ED25519 -out "$signing_key"
        chmod 0600 "$signing_key"
        openssl pkey -in "$signing_key" -pubout \
            -out "$output_directory/candidate-artifact.pub.pem"
        openssl pkeyutl -sign -rawin -inkey "$signing_key" \
            -in "$output_directory/candidate-artifact.manifest" \
            -out "$output_directory/candidate-artifact.sig"
        "$0" verify "$output_directory"
        printf '%s\n' "Created signed candidate artifact: $output_directory/candidate-artifact.tar"
        ;;
    verify)
        [[ -f $output_directory/candidate-artifact.tar \
            && -f $output_directory/candidate-artifact.manifest \
            && -f $output_directory/candidate-artifact.pub.pem \
            && -f $output_directory/candidate-artifact.sig \
            && -f $output_directory/artifacts.sha256 \
            && -f $output_directory/candidate-package.sha256 ]] || {
            printf 'candidate artifact evidence is incomplete: %s\n' "$output_directory" >&2
            exit 1
        }
        openssl pkeyutl -verify -rawin -pubin \
            -inkey "$output_directory/candidate-artifact.pub.pem" \
            -in "$output_directory/candidate-artifact.manifest" \
            -sigfile "$output_directory/candidate-artifact.sig" >/dev/null
        mapfile -t candidate_manifest_lines < "$output_directory/candidate-artifact.manifest"
        mapfile -t package_digest_lines < "$output_directory/candidate-package.sha256"
        mapfile -t artifact_digest_lines < "$output_directory/artifacts.sha256"
        [[ ${#package_digest_lines[@]} -eq 1 \
            && ${package_digest_lines[0]} =~ ^([0-9a-f]{64})\ \ candidate-artifact\.tar$ ]] || {
            printf '%s\n' 'candidate package digest record is malformed' >&2
            exit 1
        }
        package_digest=${BASH_REMATCH[1]}
        actual_package_digest=$(sha256sum -- "$output_directory/candidate-artifact.tar" \
            | cut -d ' ' -f 1)
        [[ $actual_package_digest == "$package_digest" ]] || {
            printf '%s\n' 'candidate archive digest does not match its package record' >&2
            exit 1
        }
        for asset in web/index.html web/app.js web/style.css web/favicon.svg; do
            tar --list --file "$output_directory/candidate-artifact.tar" -- "$asset" \
                >/dev/null 2>&1 || {
                printf 'signed candidate archive omits required UI asset: %s\n' "$asset" >&2
                exit 1
            }
        done
        ((${#candidate_manifest_lines[@]} >= 6)) \
            || { printf '%s\n' 'candidate artifact manifest is incomplete' >&2; exit 1; }
        [[ ${candidate_manifest_lines[0]} == 'format homekhelper-candidate-v1' \
            && ${candidate_manifest_lines[1]} =~ ^commit\ ([0-9a-f]{40}|[0-9a-f]{64})$ ]] || {
            printf '%s\n' 'candidate artifact manifest header is malformed' >&2
            exit 1
        }
        manifest_header_count=2
        if [[ ${candidate_manifest_lines[2]} == worktree-inventory-sha256\ * ]]; then
            [[ ${candidate_manifest_lines[2]} =~ ^worktree-inventory-sha256\ [0-9a-f]{64}$ ]] || {
                printf '%s\n' 'candidate worktree inventory digest is malformed' >&2
                exit 1
            }
            worktree_digest=${candidate_manifest_lines[2]#worktree-inventory-sha256 }
            [[ -f $output_directory/worktree.txt && ! -L $output_directory/worktree.txt ]] || {
                printf '%s\n' 'signed candidate worktree inventory is missing or unsafe' >&2
                exit 1
            }
            actual_worktree_digest=$(sha256sum -- "$output_directory/worktree.txt" | cut -d ' ' -f 1)
            [[ $actual_worktree_digest == "$worktree_digest" ]] || {
                printf '%s\n' 'candidate worktree inventory does not match its signed digest' >&2
                exit 1
            }
            manifest_header_count=3
        elif [[ -e $output_directory/worktree.txt || -L $output_directory/worktree.txt ]]; then
            printf '%s\n' 'candidate worktree inventory is not bound by the signed manifest' >&2
            exit 1
        fi
        [[ ${candidate_manifest_lines[$manifest_header_count]} == source-artifact-digests ]] || {
            printf '%s\n' 'candidate artifact manifest has no artifact-digest section' >&2
            exit 1
        }
        artifact_section_start=$((manifest_header_count + 1))
        artifact_section_end=$((artifact_section_start + ${#artifact_digest_lines[@]}))
        [[ ${candidate_manifest_lines[$artifact_section_end]:-} == signed-package-digest \
            && ${#candidate_manifest_lines[@]} -eq $((artifact_section_end + 2)) \
            && ${candidate_manifest_lines[$((artifact_section_end + 1))]} == "${package_digest_lines[0]}" ]] || {
            printf '%s\n' 'candidate manifest does not bind its external digest records' >&2
            exit 1
        }
        for index in "${!artifact_digest_lines[@]}"; do
            [[ ${candidate_manifest_lines[$((artifact_section_start + index))]} \
                == "${artifact_digest_lines[$index]}" ]] || {
                printf '%s\n' 'candidate artifact inventory differs from its signed manifest' >&2
                exit 1
            }
        done
        declare -A candidate_artifact_digests=()
        while read -r digest path extra; do
            [[ -z ${extra:-} && $digest =~ ^[0-9a-f]{64}$ \
                && $path =~ ^target/(debug/(homekhelperd|homekhelper-privileged|homekhelper-webdav|homekhelper-generation-resolver|homekhelper-buildd|homectl|corec|homekhelper-wasm-component-worker)|release/homekhelperd)$ ]] || {
                printf 'candidate artifact digest inventory has an invalid entry: %s\n' "$path" >&2
                exit 1
            }
            [[ -z ${candidate_artifact_digests[$path]+x} ]] || {
                printf 'candidate artifact digest inventory contains a duplicate: %s\n' "$path" >&2
                exit 1
            }
            candidate_artifact_digests[$path]=$digest
        done < "$output_directory/artifacts.sha256"
        for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
            homekhelper-generation-resolver homekhelper-buildd homectl corec; do
            [[ -n ${candidate_artifact_digests[target/debug/$binary]+x} ]] || {
                printf 'candidate artifact digest inventory omits target/debug/%s\n' "$binary" >&2
                exit 1
            }
        done
        [[ -n ${candidate_artifact_digests[target/release/homekhelperd]+x} ]] || {
            printf '%s\n' 'candidate artifact digest inventory omits target/release/homekhelperd' >&2
            exit 1
        }
        (( ${#candidate_artifact_digests[@]} == 8 || ${#candidate_artifact_digests[@]} == 9 )) || {
            printf '%s\n' 'candidate artifact digest inventory must contain seven debug tools, the release daemon, and at most one optional worker' >&2
            exit 1
        }
        for path in "${!candidate_artifact_digests[@]}"; do
            if ! actual_digest=$(tar --extract --to-stdout --file \
                "$output_directory/candidate-artifact.tar" -- "$path" 2>/dev/null \
                | sha256sum | cut -d ' ' -f 1); then
                printf 'candidate archive is missing or cannot read %s\n' "$path" >&2
                exit 1
            fi
            [[ $actual_digest == "${candidate_artifact_digests[$path]}" ]] || {
                printf 'candidate archive binary digest does not match %s\n' "$path" >&2
                exit 1
            }
        done
        ;;
    *)
        usage
        ;;
esac
