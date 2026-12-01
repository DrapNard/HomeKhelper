#!/usr/bin/env bash
set -Eeuo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-catalog-publisher-test.XXXXXXXX")
trap 'rm -rf -- "$temporary_root"' EXIT

mkdir -- "$temporary_root/manifests" "$temporary_root/bin"
printf '{}\n' > "$temporary_root/manifests/zeta.json"
printf '{}\n' > "$temporary_root/manifests/alpha.json"
cat > "$temporary_root/bin/corec" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$HOMEKHELPER_TEST_ARGS"
for ((index = 1; index < $#; index++)); do
    if [[ ${!index} == --output ]]; then
        output_index=$((index + 1))
        mkdir -p -- "${!output_index}"
        break
    fi
done
EOF
chmod +x "$temporary_root/bin/corec"

HOMEKHELPER_COREC="$temporary_root/bin/corec" \
HOMEKHELPER_TEST_ARGS="$temporary_root/args" \
    "$repo_root/tools/publish_plugin_catalog.sh" \
    --manifest-dir "$temporary_root/manifests" \
    --output "$temporary_root/output" \
    --expires-in-secs 3600

python3 - "$temporary_root/args" "$temporary_root/manifests" "$temporary_root/output" <<'PY'
from pathlib import Path
import sys

args = Path(sys.argv[1]).read_text().splitlines()
manifest_dir = Path(sys.argv[2])
output = Path(sys.argv[3])
assert args[:4] == ["registry-publish", "--expires-in-secs", "3600", "--output"]
assert args[4] == str(output)
assert args[5:] == [
    value
    for path in sorted(manifest_dir.glob("*.json"))
    for value in ("--plugin", str(path))
]
PY

if HOMEKHELPER_COREC="$temporary_root/bin/corec" \
    HOMEKHELPER_TEST_ARGS="$temporary_root/should-not-run" \
    "$repo_root/tools/publish_plugin_catalog.sh" \
    --manifest-dir "$temporary_root/manifests" \
    --output "$temporary_root/output" >/dev/null 2>&1; then
    printf '%s\n' 'existing output must be refused' >&2
    exit 1
fi
[[ ! -e $temporary_root/should-not-run ]] || {
    printf '%s\n' 'corec must not run when output already exists' >&2
    exit 1
}

mkdir -- "$temporary_root/empty"
if HOMEKHELPER_COREC="$temporary_root/bin/corec" \
    HOMEKHELPER_TEST_ARGS="$temporary_root/should-not-run" \
    "$repo_root/tools/publish_plugin_catalog.sh" \
    --manifest-dir "$temporary_root/empty" \
    --output "$temporary_root/empty-output" >/dev/null 2>&1; then
    printf '%s\n' 'empty manifest directories must be refused' >&2
    exit 1
fi
[[ ! -e $temporary_root/should-not-run ]] || {
    printf '%s\n' 'corec must not run when there are no manifests' >&2
    exit 1
}

printf '%s\n' 'plugin catalog publisher wrapper checks passed'
