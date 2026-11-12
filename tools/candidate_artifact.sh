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

        readonly stage_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-candidate.XXXXXXXX")
        readonly signing_key="$stage_directory/.candidate-signing-key.pem"
        cleanup() {
            rm -f -- "$signing_key"
            rm -rf -- "$stage_directory"
        }
        trap cleanup EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM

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

        mkdir -p -- "$stage_directory/target/debug" "$stage_directory/target/release"
        cp -- "$root_directory/LICENSE" "$stage_directory/LICENSE"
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
            LICENSE packaging target/debug target/release
        (
            cd -- "$output_directory"
            sha256sum candidate-artifact.tar > candidate-package.sha256
        )

        {
            printf 'format homekhelper-candidate-v1\n'
            printf 'commit %s\n' "$(git -C "$root_directory" rev-parse HEAD)"
            if [[ -f $output_directory/worktree.txt ]]; then
                printf 'worktree-inventory-sha256 '
                sha256sum "$output_directory/worktree.txt" | cut -d ' ' -f 1
            fi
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
