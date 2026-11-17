#!/usr/bin/env bash
# Create or verify a standalone, dependency-complete Debian 13 QCOW2 for the restricted
# three-node acceptance gate. This script never boots the guest, installs packages, or changes
# the source image. `prepare` only reads the source chain and writes a new destination image.
set -euo pipefail

readonly required_packages=(
    acl
    iproute2
    nginx
    dnsmasq
    dnsutils
    btrfs-progs
    python3-websockets
    curl
    openssl
)

usage() {
    cat >&2 <<'USAGE'
Usage:
  tools/nodes_offline_base.sh prepare SOURCE_QCOW2 NEW_STANDALONE_QCOW2
  tools/nodes_offline_base.sh verify STANDALONE_QCOW2

`prepare` verifies the installed Debian 13 package set, then flattens SOURCE_QCOW2 and its
backing chain into a new standalone QCOW2. The destination must not exist.
`verify` checks that an image is standalone and contains the required Debian 13 packages.
Both modes are read-only with respect to their input images. `prepare` writes only its new output.

Requires qemu-img, virt-cat (libguestfs tools), python3, and sha256sum. No guest is booted and
no package installation or network access is performed.
USAGE
    exit "${1:-2}"
}

die() {
    printf 'nodes offline image: %s\n' "$*" >&2
    exit 1
}

readonly mode="${1:-}"
case "$mode" in
    -h|--help)
        usage 0
        ;;
    prepare)
        [[ $# == 3 ]] || usage
        readonly source_argument=$2
        readonly destination_argument=$3
        ;;
    verify)
        [[ $# == 2 ]] || usage
        readonly source_argument=$2
        readonly destination_argument=''
        ;;
    *)
        usage
        ;;
esac

for command in qemu-img virt-cat python3 sha256sum realpath; do
    command -v "$command" >/dev/null 2>&1 || die "required command is missing: $command"
done

[[ -f $source_argument && ! -L $source_argument ]] || die 'source must be a regular, non-symlink file'
readonly source_image=$(realpath --canonicalize-existing -- "$source_argument")

image_info() {
    local image=$1
    qemu-img info --output=json --backing-chain "$image"
}

validate_qcow_image() {
    local image=$1 expected_standalone=$2
    image_info "$image" | python3 -c '
import json, sys

try:
    chain = json.load(sys.stdin)
except json.JSONDecodeError as error:
    raise SystemExit(f"invalid qemu-img metadata: {error}")
if isinstance(chain, dict):
    chain = [chain]
if not chain or any(item.get("format") != "qcow2" for item in chain):
    raise SystemExit("image and backing chain must use QCOW2")
top = chain[0]
if top.get("format-specific", {}).get("data", {}).get("corrupt", False):
    raise SystemExit("QCOW2 image is marked corrupt")
if sys.argv[1] == "1" and (len(chain) != 1 or top.get("backing-filename")):
    raise SystemExit("offline base must be a standalone QCOW2 with no backing image")
' "$expected_standalone" || die "QCOW2 validation failed: $image"
}

ensure_image_chain_is_inactive() {
    local image=$1
    image_info "$image" | python3 -c '
import json, os, sys

try:
    chain = json.load(sys.stdin)
except json.JSONDecodeError as error:
    raise SystemExit(f"invalid qemu-img metadata: {error}")
if isinstance(chain, dict):
    chain = [chain]
paths = {os.path.realpath(item["filename"]) for item in chain if item.get("filename")}
paths.add(os.path.realpath(sys.argv[1]))
identities = set()
for path in paths:
    try:
        stat = os.stat(path)
    except OSError as error:
        raise SystemExit(f"cannot stat image-chain member {path}: {error}")
    identities.add((stat.st_dev, stat.st_ino))

for process in os.listdir("/proc"):
    if not process.isdecimal():
        continue
    fd_directory = f"/proc/{process}/fd"
    try:
        descriptors = os.listdir(fd_directory)
    except OSError:
        continue
    for descriptor in descriptors:
        try:
            stat = os.stat(f"{fd_directory}/{descriptor}")
        except OSError:
            continue
        if (stat.st_dev, stat.st_ino) in identities:
            raise SystemExit(f"image chain is open by process {process}; stop that guest before preparing it")
' "$image" || die "could not establish that the image chain is inactive: $image"
}

validate_guest_packages() {
    local image=$1
    local os_release
    os_release=$(virt-cat --ro -a "$image" /etc/os-release) || die "cannot read /etc/os-release from $image"
    printf '%s\n' "$os_release" | python3 -c '
import sys

fields = {}
for line in sys.stdin:
    if "=" in line:
        key, value = line.rstrip("\n").split("=", 1)
        fields[key] = value.strip().strip("\"")
if fields.get("ID") != "debian" or fields.get("VERSION_ID") != "13":
    raise SystemExit("offline base must be Debian 13")
' || die "guest OS check failed: $image"

    virt-cat --ro -a "$image" /var/lib/dpkg/status |
        python3 -c '
import sys

required = set(sys.argv[1:])
installed = set()
for paragraph in sys.stdin.read().split("\n\n"):
    fields = {}
    for line in paragraph.splitlines():
        if line and not line[0].isspace() and ":" in line:
            key, value = line.split(":", 1)
            fields[key] = value.strip()
    if fields.get("Status") == "install ok installed":
        installed.add(fields.get("Package", ""))
missing = sorted(required - installed)
if missing:
    raise SystemExit("offline base is missing installed packages: " + ", ".join(missing))
' "${required_packages[@]}" || die "guest package check failed: $image"
}

validate_qcow_image "$source_image" 0
validate_guest_packages "$source_image"

if [[ $mode == verify ]]; then
    validate_qcow_image "$source_image" 1
    sha256sum -- "$source_image"
    exit 0
fi

readonly destination_directory_argument=$(dirname -- "$destination_argument")
readonly destination_name=$(basename -- "$destination_argument")
[[ $destination_name != . && $destination_name != .. && -n $destination_name ]] || usage
[[ -d $destination_directory_argument ]] || die 'destination directory must already exist'
readonly destination_directory=$(cd -- "$destination_directory_argument" && pwd)
readonly destination_image="$destination_directory/$destination_name"
[[ ! -e $destination_image && ! -L $destination_image ]] || die 'destination already exists; refusing to overwrite'
[[ $destination_image != "$source_image" ]] || die 'source and destination must differ'
ensure_image_chain_is_inactive "$source_image"

temporary_directory=$(mktemp -d "$destination_directory/.nodes-offline-base.XXXXXXXX")
cleanup() {
    [[ -z ${temporary_directory:-} ]] || rm -rf -- "$temporary_directory"
}
trap cleanup EXIT
temporary_image="$temporary_directory/debian13-nodes-base.qcow2"

qemu-img convert -p -f qcow2 -O qcow2 "$source_image" "$temporary_image"
chmod 0600 "$temporary_image"
validate_qcow_image "$temporary_image" 1
validate_guest_packages "$temporary_image"
mv -- "$temporary_image" "$destination_image"
temporary_directory=''
trap - EXIT
printf 'Prepared standalone Debian 13 offline base: %s\n' "$destination_image"
sha256sum -- "$destination_image"
