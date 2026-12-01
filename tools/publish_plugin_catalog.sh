#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage: tools/publish_plugin_catalog.sh --manifest-dir DIR --output NEW_DIR [--expires-in-secs SECONDS]

Build an unsigned, hash-only catalog with corec. Every manifest must identify an exact
public GitHub source commit and a published GitHub Release asset whose API SHA-256 digest
matches its plugin payload. The output is local; this command does not publish or host it.
EOF
}

fail() {
    printf 'publish-plugin-catalog: %s\n' "$1" >&2
    exit 1
}

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
manifest_dir=''
output_dir=''
expires_in_secs=86400

while (($#)); do
    case "$1" in
        --manifest-dir)
            (($# >= 2)) || { usage >&2; exit 2; }
            manifest_dir=$2
            shift 2
            ;;
        --output)
            (($# >= 2)) || { usage >&2; exit 2; }
            output_dir=$2
            shift 2
            ;;
        --expires-in-secs)
            (($# >= 2)) || { usage >&2; exit 2; }
            expires_in_secs=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            fail "unknown argument: $1"
            ;;
    esac
done

[[ -n $manifest_dir && -n $output_dir ]] || { usage >&2; exit 2; }
[[ $expires_in_secs =~ ^[0-9]+$ ]] || fail 'expiry must be an integer number of seconds'
((expires_in_secs >= 1 && expires_in_secs <= 7776000)) \
    || fail 'expiry must be between 1 second and 90 days'

manifest_dir=$(realpath -e -- "$manifest_dir") || fail 'manifest directory does not exist'
[[ -d $manifest_dir && ! -L $manifest_dir ]] || fail 'manifest path must be a real directory'

declare -a manifest_paths=()
while IFS= read -r -d '' manifest_path; do
    [[ -f $manifest_path && ! -L $manifest_path ]] \
        || fail "manifest must be a regular non-symlink file: $manifest_path"
    manifest_paths+=("$manifest_path")
done < <(find "$manifest_dir" -mindepth 1 -maxdepth 1 -type f -name '*.json' -print0 | sort -z)

((${#manifest_paths[@]} > 0)) || fail 'manifest directory contains no top-level .json plugin manifests'

corec=${HOMEKHELPER_COREC:-}
if [[ -z $corec ]]; then
    if [[ -x $repo_root/target/release/corec ]]; then
        corec=$repo_root/target/release/corec
    elif [[ -x $repo_root/target/debug/corec ]]; then
        corec=$repo_root/target/debug/corec
    else
        corec=$(command -v corec || true)
    fi
fi
[[ -n $corec && -x $corec ]] || fail 'corec executable not found; build it or set HOMEKHELPER_COREC'

[[ ! -e $output_dir && ! -L $output_dir ]] \
    || fail 'output path already exists; choose a new directory to preserve published snapshots'

corec_args=(registry-publish --expires-in-secs "$expires_in_secs" --output "$output_dir")
for manifest_path in "${manifest_paths[@]}"; do
    corec_args+=(--plugin "$manifest_path")
done
exec "$corec" "${corec_args[@]}"
