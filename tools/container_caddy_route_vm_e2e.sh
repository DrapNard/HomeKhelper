#!/usr/bin/env bash
# Provision a fresh, loopback-only Debian guest and exercise Docker/Podman app edits through the
# real browser and Caddy provider. The test creates a random guest-only admin secret transiently;
# it never reads a host account password or changes host routes, firewall rules, bridges, listeners,
# or proxy configuration.
set -euo pipefail

: "${HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E:?set to 1 to create the disposable test guest}"
[[ $HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E must be 1' >&2
  exit 2
}

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly suffix="$(date +%s)-$$-$RANDOM"
readonly default_vm_root="${TMPDIR:-/var/tmp}/homekhelper-container-caddy-$suffix"
readonly vm_root="${HOMEKHELPER_CONTAINER_CADDY_VM_ROOT:-$default_vm_root}"
readonly vm_name="homekhelper-caddy-$suffix"
readonly provision_log="${TMPDIR:-/var/tmp}/homekhelper-container-caddy-provision-$suffix.log"
readonly candidate_directory="${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-}"
readonly helper_candidate_root="${TMPDIR:-/var/tmp}/homekhelper-caddy-candidate-tools-$suffix"
readonly preserved_log_directory="${HOMEKHELPER_CONTAINER_CADDY_LOG_DIRECTORY:-}"
readonly image_mode="${HOMEKHELPER_VM_IMAGE_MODE:-offline}"
readonly allow_guest_external_network="${HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK:-0}"
readonly guest_offline_mode="$([[ $image_mode == offline ]] && printf 1 || printf 0)"
vm_ssh_port=''
keep_failed_vm="${HOMEKHELPER_KEEP_FAILED_VM:-0}"
[[ $keep_failed_vm == 0 || $keep_failed_vm == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_KEEP_FAILED_VM must be 0 or 1' >&2
  exit 2
}
[[ $allow_guest_external_network == 0 || $allow_guest_external_network == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK must be 0 or 1.' >&2
  exit 2
}
case "$image_mode:$allow_guest_external_network" in
  offline:0) readonly expected_restrict='restrict=on' ;;
  online:1)
    readonly expected_restrict=''
    printf '%s\n' \
      'WARNING: guest external network access is enabled by explicit opt-in.' \
      'Guest apt operations can contact configured Debian mirrors; Docker/Podman can contact OCI registries.' \
      'The test Caddy uses internal TLS, but any configured ACME issuer may also contact external services.' >&2
    ;;
  online:0)
    printf '%s\n' 'Online guest networking requires HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1.' >&2
    exit 2
    ;;
  offline:1)
    printf '%s\n' 'HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1 requires HOMEKHELPER_VM_IMAGE_MODE=online.' >&2
    exit 2
    ;;
  *)
    printf '%s\n' 'HOMEKHELPER_VM_IMAGE_MODE must be offline or online.' >&2
    exit 2
    ;;
esac
guest_ssh() {
  nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$vm_root/known_hosts" \
    -i "$vm_root/id_ed25519" -p "$vm_ssh_port" root@127.0.0.1 "$@"
}

if [[ $image_mode == offline ]]; then
  offline_preflight_missing=()
  if [[ -z ${HOMEKHELPER_VM_BASE_IMAGE:-} ]]; then
    offline_preflight_missing+=('HOMEKHELPER_VM_BASE_IMAGE: path to the self-contained Debian 13 QCOW2')
  elif [[ ! -f $HOMEKHELPER_VM_BASE_IMAGE || -L $HOMEKHELPER_VM_BASE_IMAGE ]]; then
    offline_preflight_missing+=('HOMEKHELPER_VM_BASE_IMAGE: must be a regular, non-symlink QCOW2 file')
  elif command -v qemu-img >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    qcow2_info=$(qemu-img info --output=json "$HOMEKHELPER_VM_BASE_IMAGE" 2>/dev/null) || qcow2_info=''
    if [[ -z $qcow2_info ]]; then
      offline_preflight_missing+=('HOMEKHELPER_VM_BASE_IMAGE: qemu-img could not read the image metadata')
    else
      qcow2_issue=$(python3 -c '
import json, sys
try:
    image = json.load(sys.stdin)
except (json.JSONDecodeError, ValueError):
    print("metadata is not valid qemu-img JSON")
    raise SystemExit(0)
issues = []
if image.get("format") != "qcow2":
    issues.append("format must be qcow2 (found {!r})".format(image.get("format")))
if image.get("backing-filename"):
    issues.append("must be self-contained with no backing file")
if image.get("virtual-size", 0) < 8 * 1024**3:
    issues.append("virtual disk must be at least 8 GiB")
print("; ".join(issues))
' <<<"$qcow2_info")
      if [[ -n $qcow2_issue ]]; then
        offline_preflight_missing+=("HOMEKHELPER_VM_BASE_IMAGE: $qcow2_issue")
      fi
    fi
  fi
  if [[ -z ${HOMEKHELPER_VM_BASE_IMAGE_SHA256:-} ]]; then
    offline_preflight_missing+=('HOMEKHELPER_VM_BASE_IMAGE_SHA256: exact SHA-256 for that QCOW2')
  elif [[ ! $HOMEKHELPER_VM_BASE_IMAGE_SHA256 =~ ^[[:xdigit:]]{64}$ ]]; then
    offline_preflight_missing+=('HOMEKHELPER_VM_BASE_IMAGE_SHA256: must be exactly 64 hexadecimal characters')
  elif [[ -n ${HOMEKHELPER_VM_BASE_IMAGE:-} && -f $HOMEKHELPER_VM_BASE_IMAGE && ! -L $HOMEKHELPER_VM_BASE_IMAGE ]] \
    && [[ $(sha256sum -- "$HOMEKHELPER_VM_BASE_IMAGE" | cut -d ' ' -f 1) != "${HOMEKHELPER_VM_BASE_IMAGE_SHA256,,}" ]]; then
    offline_preflight_missing+=('HOMEKHELPER_VM_BASE_IMAGE_SHA256: configured digest does not match the QCOW2')
  fi
  if [[ -z $candidate_directory ]]; then
    offline_preflight_missing+=('HOMEKHELPER_SIGNED_CANDIDATE_DIR: verified candidate built from the current HEAD')
  elif [[ ! -d $candidate_directory || -L $candidate_directory ]]; then
    offline_preflight_missing+=('HOMEKHELPER_SIGNED_CANDIDATE_DIR: must name a regular candidate directory')
  elif ! tools/candidate_artifact.sh verify "$candidate_directory" >/dev/null 2>&1; then
    offline_preflight_missing+=('HOMEKHELPER_SIGNED_CANDIDATE_DIR: manifest or payload digest verification failed')
  elif [[ $(sed -n 's/^commit //p' "$candidate_directory/candidate-artifact.manifest") != "$(git -C "$root_directory" rev-parse HEAD)" ]]; then
    offline_preflight_missing+=('HOMEKHELPER_SIGNED_CANDIDATE_DIR: verified candidate commit does not match the current checkout HEAD')
  fi
  for executable in qemu-system-x86_64 qemu-img ssh scp taskset chromium python3 openssl; do
    command -v "$executable" >/dev/null 2>&1 || offline_preflight_missing+=("host executable: $executable")
  done
  if ((${#offline_preflight_missing[@]})); then
    printf '%s\n' \
      'OpenVSCode full E2E offline preflight failed; no VM has been created and guest networking remains disabled.' \
      'Provide or install each missing host prerequisite:' >&2
    printf '  - %s\n' "${offline_preflight_missing[@]}" >&2
    printf '%s\n' \
      'The offline QCOW2 must already contain Docker, Podman, Caddy, Chromium, acl, iptables, docker-registry, and these images in both runtimes:' \
      '  docker.io/library/nginx:1.27.2-alpine' \
      '  docker.io/library/nginx:1.27.3-alpine' \
      '  gitpod/openvscode-server@sha256:5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e' \
      'The guest-side preflight verifies those packages/images before the installer or test can pull anything.' >&2
    exit 2
  fi
fi
for network_setting in HOMEKHELPER_VM_LAN_MODE HOMEKHELPER_VM_LAN_PORT HOMEKHELPER_VM_LAN_ADDRESS \
  HOMEKHELPER_VM_LAN_MAC HOMEKHELPER_VM_LAN_LINKS; do
  if [[ -n ${!network_setting:-} ]]; then
    printf 'This single-guest harness refuses additional guest networks (%s is set).\n' "$network_setting" >&2
    exit 2
  fi
done
[[ -n $candidate_directory ]] || {
  printf '%s\n' 'Set HOMEKHELPER_SIGNED_CANDIDATE_DIR to a verified candidate for this end-to-end gate.' >&2
  exit 2
}
readonly candidate_directory_absolute=$(cd -- "$candidate_directory" && pwd -P)
tools/candidate_artifact.sh verify "$candidate_directory_absolute"
readonly candidate_commit=$(sed -n 's/^commit //p' "$candidate_directory_absolute/candidate-artifact.manifest")
[[ $candidate_commit == "$(git -C "$root_directory" rev-parse HEAD)" ]] || {
  printf '%s\n' 'Verified candidate does not match the current HEAD.' >&2
  exit 2
}
if [[ -e $vm_root ]]; then
  printf '%s\n' 'Refusing to overwrite a preexisting disposable guest path.' >&2
  exit 1
fi
vm_storage_probe=$(dirname -- "$vm_root")
while [[ ! -e $vm_storage_probe ]]; do
  vm_storage_probe=$(dirname -- "$vm_storage_probe")
done
if [[ $(stat -f -c %T -- "$vm_storage_probe") == tmpfs ]]; then
  printf '%s\n' \
    'Refusing to place the disposable VM on tmpfs; set TMPDIR=/var/tmp or choose a disk-backed HOMEKHELPER_CONTAINER_CADDY_VM_ROOT.' >&2
  exit 1
fi
vm_storage_available_bytes=$(df -B1 --output=avail "$vm_storage_probe" | tail -n 1 | tr -d '[:space:]')
if [[ ! $vm_storage_available_bytes =~ ^[0-9]+$ ]] || (( vm_storage_available_bytes < 17179869184 )); then
  printf '%s\n' 'Refusing to provision the disposable VM with less than 16 GiB free on its backing filesystem.' >&2
  exit 1
fi

cleanup() {
  local status=$? guest_pid command_line
  if ! tools/candidate_artifact.sh verify "$candidate_directory_absolute" >/dev/null; then
    printf '%s\n' 'The verified candidate changed or failed verification during the Compose/Caddy gate.' >&2
    status=1
  fi
  if [[ $(git -C "$root_directory" rev-parse HEAD) != "$candidate_commit" ]]; then
    printf '%s\n' 'The checkout commit changed during the signed Compose/Caddy gate.' >&2
    status=1
  fi
  if (( status != 0 )) && [[ $keep_failed_vm == 1 && -s $vm_root/qemu.pid ]]; then
    printf 'Preserving failed disposable VM at %s (SSH port %s) for diagnosis.\n' \
      "$vm_root" "$vm_ssh_port" >&2
    rm -f -- "$provision_log"
    rm -rf -- "$helper_candidate_root"
    unset admin_password
    exit "$status"
  fi
  if [[ -s $vm_root/qemu.pid ]]; then
    guest_pid=$(<"$vm_root/qemu.pid")
    if [[ $guest_pid =~ ^[0-9]+$ && -r /proc/$guest_pid/cmdline ]]; then
      command_line=$(tr '\0' ' ' < "/proc/$guest_pid/cmdline")
      if [[ $command_line == *"$vm_root/homekhelper-debian13.qcow2"* ]]; then
        ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=yes \
          -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
          -p "$vm_ssh_port" root@127.0.0.1 'shutdown -h now' >/dev/null 2>&1 || true
        for _ in $(seq 1 20); do
          kill -0 "$guest_pid" 2>/dev/null || break
          sleep 1
        done
        if kill -0 "$guest_pid" 2>/dev/null; then
          kill "$guest_pid" 2>/dev/null || true
        fi
      fi
    fi
  fi
  if [[ -f $vm_root/homekhelper-debian13.qcow2 ]]; then
    if qemu-img check "$vm_root/homekhelper-debian13.qcow2" > "$vm_root/qemu-img-check-overlay.log" 2>&1; then
      :
    else
      status=1
    fi
  fi
  if [[ -n ${HOMEKHELPER_VM_BASE_IMAGE:-} && -f $HOMEKHELPER_VM_BASE_IMAGE ]]; then
    base_check_log=/dev/null
    if [[ -d $vm_root && ! -L $vm_root ]]; then
      base_check_log="$vm_root/qemu-img-check-base.log"
    fi
    if qemu-img check "$HOMEKHELPER_VM_BASE_IMAGE" > "$base_check_log" 2>&1; then
      :
    else
      status=1
    fi
  fi
  if [[ -n $preserved_log_directory ]]; then
    install -d -m 0700 "$preserved_log_directory"
    for log_file in "$provision_log" "$vm_root/serial.log" \
      "$vm_root/openvscode-docker-guest.log" "$vm_root/openvscode-docker-tunnel.log" \
      "$vm_root/openvscode-docker-browser.log" "$vm_root/openvscode-podman-guest.log" \
      "$vm_root/openvscode-podman-tunnel.log" "$vm_root/openvscode-podman-browser.log" \
      "$vm_root/qemu-img-check-overlay.log" "$vm_root/qemu-img-check-base.log"; do
      if [[ -f $log_file ]]; then
        install -m 0600 "$log_file" "$preserved_log_directory/${log_file##*/}"
      fi
    done
  fi
  rm -rf -- "$vm_root"
  rm -f -- "$provision_log"
  rm -rf -- "$helper_candidate_root"
  unset admin_password
  exit "$status"
}
trap cleanup EXIT

install --directory --mode 0700 "$helper_candidate_root/target"
tar --extract --file "$candidate_directory_absolute/candidate-artifact.tar" \
  --directory "$helper_candidate_root" --no-same-owner --no-same-permissions \
  target/debug/homekhelper-privileged
[[ -x $helper_candidate_root/target/debug/homekhelper-privileged ]] || {
  printf '%s\n' 'Verified candidate does not contain the privileged helper required by the firewall fixture.' >&2
  exit 2
}

verify_qemu_network_argv() {
  local stage=$1 guest_pid qemu_executable arg next index nic_count=0 nic_value='' hostfwd_count=0 expected_nic
  local drive_count=0 pidfile_count=0
  local -a qemu_argv=()

  [[ -s $vm_root/qemu.pid ]] || {
    printf 'Refusing to continue: QEMU pid file is missing before %s.\n' "$stage" >&2
    return 1
  }
  guest_pid=$(<"$vm_root/qemu.pid")
  [[ $guest_pid =~ ^[0-9]+$ && -r /proc/$guest_pid/cmdline ]] || {
    printf 'Refusing to continue: QEMU pid is invalid before %s.\n' "$stage" >&2
    return 1
  }
  qemu_executable=$(readlink -- "/proc/$guest_pid/exe") || {
    printf 'Refusing to continue: cannot resolve QEMU executable before %s.\n' "$stage" >&2
    return 1
  }
  [[ ${qemu_executable##*/} == qemu-system-x86_64 ]] || {
    printf 'Refusing to continue: pid in qemu.pid is not qemu-system-x86_64 before %s.\n' "$stage" >&2
    return 1
  }
  mapfile -d '' -t qemu_argv < "/proc/$guest_pid/cmdline"
  for ((index = 0; index < ${#qemu_argv[@]}; index++)); do
    arg=${qemu_argv[index]}
    if [[ $arg == -nic ]]; then
      ((nic_count += 1))
      ((index + 1 < ${#qemu_argv[@]})) || {
        printf 'Refusing to continue: QEMU has an incomplete NIC argument before %s.\n' "$stage" >&2
        return 1
      }
      nic_value=${qemu_argv[index + 1]}
      [[ $nic_value == user,* ]] || {
        printf 'Refusing to continue: QEMU NIC is not user-mode before %s.\n' "$stage" >&2
        return 1
      }
      [[ ,$nic_value, == *,hostfwd=tcp:127.0.0.1:"$vm_ssh_port"-:22,* ]] || {
        printf 'Refusing to continue: QEMU SSH forwarding is not loopback-only before %s.\n' "$stage" >&2
        return 1
      }
      [[ $nic_value == *"hostfwd=tcp:127.0.0.1:${vm_ssh_port}-:22"* ]] \
        && ((hostfwd_count += 1))
    elif [[ $arg == -netdev ]]; then
      printf 'Refusing to continue: additional QEMU network backend found before %s.\n' "$stage" >&2
      return 1
    elif [[ $arg == -drive && $((index + 1)) -lt ${#qemu_argv[@]} ]]; then
      next=${qemu_argv[index + 1]}
      [[ $next == "file=$vm_root/homekhelper-debian13.qcow2,"* ]] && ((drive_count += 1))
    elif [[ $arg == -pidfile && $((index + 1)) -lt ${#qemu_argv[@]} ]]; then
      next=${qemu_argv[index + 1]}
      [[ $next == "$vm_root/qemu.pid" ]] && ((pidfile_count += 1))
    fi
  done
  (( nic_count == 1 && hostfwd_count == 1 && drive_count == 1 && pidfile_count == 1 )) || {
    printf 'Refusing to continue: QEMU disk, pidfile, or loopback SSH network profile is unsafe before %s.\n' "$stage" >&2
    return 1
  }

  expected_nic="user,${expected_restrict:+$expected_restrict,}model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${vm_ssh_port}-:22"
  [[ $nic_value == "$expected_nic" ]] || {
    printf 'Refusing to continue: active QEMU NIC differs from the approved network profile before %s.\n' "$stage" >&2
    return 1
  }
}

verify_offline_guest_prerequisites() {
  [[ $image_mode == offline ]] || return 0
  verify_qemu_network_argv 'offline prerequisite inspection'
  ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
    -p "$vm_ssh_port" root@127.0.0.1 'bash -s' <<'REMOTE'
set -euo pipefail
for executable in docker podman caddy chromium iptables iptables-save ip6tables-save /usr/bin/docker-registry; do
  command -v "$executable" >/dev/null || {
    printf 'Offline OpenVSCode E2E requires preinstalled executable: %s\\n' "$executable" >&2
    exit 2
  }
done
dpkg-query -W -f='${Status}' acl 2>/dev/null | grep -q 'install ok installed'
systemctl start docker.service
docker info >/dev/null
for image in \
  docker.io/library/nginx:1.27.2-alpine \
  docker.io/library/nginx:1.27.3-alpine \
  gitpod/openvscode-server@sha256:5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e; do
  docker image inspect "$image" >/dev/null || {
    printf 'Offline OpenVSCode E2E requires preloaded Docker image: %s\\n' "$image" >&2
    exit 2
  }
  podman image inspect "$image" >/dev/null || {
    printf 'Offline OpenVSCode E2E requires preloaded Podman image: %s\\n' "$image" >&2
    exit 2
  }
done
REMOTE
}

cd "$root_directory"
provisioned=false
for attempt in 1 2 3; do
  vm_ssh_port=$((30000 + RANDOM % 30000))
  provision_status=0
  nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 \
    HOMEKHELPER_PROVISION_VM=1 HOMEKHELPER_VM_ROOT="$vm_root" \
    HOMEKHELPER_VM_NAME="$vm_name" HOMEKHELPER_VM_HOSTNAME="$vm_name" \
    HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" HOMEKHELPER_VM_IMAGE_MODE="$image_mode" \
    HOMEKHELPER_VM_BASE_IMAGE="${HOMEKHELPER_VM_BASE_IMAGE:-}" \
    HOMEKHELPER_VM_BASE_IMAGE_SHA256="${HOMEKHELPER_VM_BASE_IMAGE_SHA256:-}" \
    tools/provision_debian13_vm.sh \
    > "$provision_log" 2>&1 || provision_status=$?
  if [[ $provision_status == 0 ]]; then
    cat "$provision_log"
    provisioned=true
    break
  fi
  if [[ -e $vm_root ]] || ! rg --quiet --ignore-case \
      'could not set up host forwarding rule|address already in use|failed to bind' "$provision_log"; then
    cat "$provision_log" >&2
    exit "$provision_status"
  fi
  printf 'QEMU loopback SSH port was occupied; retrying with a different port (%s/3).\n' "$attempt" >&2
done
if [[ $provisioned != true ]]; then
  cat "$provision_log" >&2
  printf '%s\n' 'Could not reserve a loopback SSH forwarding port for the disposable guest.' >&2
  exit 1
fi
verify_qemu_network_argv 'package installation'
verify_offline_guest_prerequisites

nice -n 19 taskset -c 2 env \
  CARGO_BUILD_JOBS=1 HOMEKHELPER_VM_ROOT="$vm_root" \
  HOMEKHELPER_VM_OFFLINE="$guest_offline_mode" \
  HOMEKHELPER_SIGNED_CANDIDATE_DIR="${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-}" \
  HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" tools/install_vm_e2e.sh
verify_qemu_network_argv 'HomeKhelper installation'

# The firewall fixture targets only its reserved guest addresses and removes its test rule on
# exit. It runs before the Caddy/runtime browser tests in the same disposable guest.
nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 \
  HOMEKHELPER_VM_ROOT="$vm_root" HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port" \
  HOMEKHELPER_VM_OFFLINE="$guest_offline_mode" \
  HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK="$allow_guest_external_network" \
  HOMEKHELPER_VM_REUSE_BUILD_ARTIFACTS=1 CARGO_TARGET_DIR="$helper_candidate_root/target" \
  tools/external_firewall_vm_e2e.sh
verify_qemu_network_argv 'firewall integration test'

admin_password=$(openssl rand -base64 36)
bootstrap_result=$(printf '%s\0' "$admin_password" | ssh -F /dev/null -o BatchMode=yes \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$vm_root/known_hosts" \
  -i "$vm_root/id_ed25519" -p "$vm_ssh_port" root@127.0.0.1 \
  'IFS= read -r -d "" password; payload=$(printf "%s" "$password" | python3 -c '\''import json,sys; print(json.dumps({"username":"integration-admin","display_name":"Disposable Caddy E2E Administrator","password":sys.stdin.read()}))'\''); status=$(curl --silent --output /dev/null --write-out "%{http_code}" --header "content-type: application/json" --data "$payload" http://127.0.0.1:9080/api/v1/auth/bootstrap); printf "%s\n" "$status"')
[[ $bootstrap_result == 201 ]] || {
  printf 'Fresh guest administrator bootstrap failed with status %s.\n' "$bootstrap_result" >&2
  exit 1
}

nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -p "$vm_ssh_port" root@127.0.0.1 \
  'install -d -m 0755 /tmp/homekhelper-openvscode-fixture'
nice -n 19 taskset -c 2 scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -P "$vm_ssh_port" tools/openvscode_runtime_inspect.py \
  "root@127.0.0.1:/tmp/homekhelper-openvscode-fixture/openvscode_runtime_inspect.py"
for runtime in docker podman; do
  printf 'Running live Caddy app-port edit E2E on disposable guest (%s).\n' "$runtime"
  (
    export HOMEKHELPER_VM_ROOT="$vm_root"
    export HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port"
    export HOMEKHELPER_VM_ADMIN_PASSWORD="$admin_password"
    export HOMEKHELPER_UI_CONTAINER_RUNTIME="$runtime"
    export HOMEKHELPER_VM_OFFLINE="$guest_offline_mode"
    export HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK="$allow_guest_external_network"
    nice -n 19 taskset -c 2 tools/container_ui_vm_e2e.sh
  )
done
nice -n 19 taskset -c 2 scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -P "$vm_ssh_port" tools/openvscode_runtime_vm_e2e.sh \
  "root@127.0.0.1:/tmp/homekhelper-openvscode-runtime-vm-e2e.sh"
nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -p "$vm_ssh_port" root@127.0.0.1 \
  "HOMEKHELPER_VM_OFFLINE='$guest_offline_mode' HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK='$allow_guest_external_network' HOMEKHELPER_OPENVSCODE_E2E_RUNTIME=docker bash /tmp/homekhelper-openvscode-runtime-vm-e2e.sh"
nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -p "$vm_ssh_port" root@127.0.0.1 \
  "HOMEKHELPER_VM_OFFLINE='$guest_offline_mode' HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK='$allow_guest_external_network' HOMEKHELPER_OPENVSCODE_E2E_RUNTIME=podman bash /tmp/homekhelper-openvscode-runtime-vm-e2e.sh"
# Each container UI scenario restores the guest's package state. Offline mode requires Caddy to
# have been included in the prepared base image; online mode may install it from Debian mirrors.
if [[ $image_mode == offline ]]; then
  guest_ssh 'command -v caddy >/dev/null && test -f /etc/caddy/Caddyfile && test ! -L /etc/caddy/Caddyfile'
else
  guest_ssh 'export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 install --yes --quiet caddy; test -f /etc/caddy/Caddyfile; test ! -L /etc/caddy/Caddyfile'
fi

# Reuse this already-installed, verified-candidate VM and the Podman image preloaded by the
# container UI gate. The migration harness creates and formats only guest-local loop images;
# its browser, API, and SSH traffic stay on guest/host loopback.
verify_qemu_network_argv 'Podman Compose Btrfs migration'
guest_ssh 'podman image inspect docker.io/library/nginx:1.27.3-alpine >/dev/null && command -v mkfs.btrfs >/dev/null'
(
  export HOMEKHELPER_RUN_PODMAN_COMPOSE_MIGRATION_UI_VM_E2E=1
  export HOMEKHELPER_VM_ROOT="$vm_root"
  export HOMEKHELPER_VM_SSH_PORT="$vm_ssh_port"
  export HOMEKHELPER_VM_ADMIN_PASSWORD="$admin_password"
  export HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory_absolute"
  export HOMEKHELPER_PODMAN_MIGRATION_IMAGE=docker.io/library/nginx:1.27.3-alpine
  nice -n 19 taskset -c 2 tools/podman_compose_migration_ui_vm_e2e.sh
)
verify_qemu_network_argv 'Podman Compose Btrfs migration completion'

nice -n 19 taskset -c 2 scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
  -P "$vm_ssh_port" tools/openvscode_browser_vm_e2e.py tools/ui_browser_vm_e2e.py \
  "root@127.0.0.1:/tmp/"

run_openvscode_host_client() {
  local runtime=$1 host_https_port dashboard_origin guest_pid tunnel_pid status=0 failure_stage=ready
  host_https_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
  dashboard_origin="https://dashboard.homekhelper.test:$host_https_port"
  local guest_output="$vm_root/openvscode-$runtime-guest.log"
  local tunnel_log="$vm_root/openvscode-$runtime-tunnel.log"
  local browser_log="$vm_root/openvscode-$runtime-browser.log"

  printf 'Starting guest OpenVSCode test (%s); host dashboard tunnel is loopback port %s.\n' \
    "$runtime" "$host_https_port"
  {
    printf '%s\0' "$admin_password"
    cat tools/openvscode_full_vm_e2e.sh
  } | nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$vm_root/known_hosts" -i "$vm_root/id_ed25519" \
    -p "$vm_ssh_port" root@127.0.0.1 \
    "HOMEKHELPER_VM_OFFLINE='$guest_offline_mode' HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK='$allow_guest_external_network' HOMEKHELPER_OPENVSCODE_E2E_RUNTIME='$runtime' HOMEKHELPER_OPENVSCODE_E2E_HOST_CLIENT=1 HOMEKHELPER_OPENVSCODE_E2E_DASHBOARD_ORIGIN='$dashboard_origin' HOMEKHELPER_OPENVSCODE_E2E_PUBLIC_PORT='$host_https_port' bash -c 'IFS= read -r -d \"\" HOMEKHELPER_OPENVSCODE_E2E_PASSWORD; export HOMEKHELPER_OPENVSCODE_E2E_PASSWORD HOMEKHELPER_VM_OFFLINE HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK; exec bash -s'" \
    >"$guest_output" 2>&1 &
  guest_pid=$!

  tunnel_pid=''
  cleanup_openvscode_host_client() {
    if [[ -n $tunnel_pid ]]; then
      kill "$tunnel_pid" 2>/dev/null || true
      wait "$tunnel_pid" 2>/dev/null || true
      tunnel_pid=''
    fi
  }
  trap cleanup_openvscode_host_client RETURN

  local ready=false
  for _ in $(seq 1 900); do
    if guest_ssh 'test -f /run/homekhelper/openvscode-host-client.ready' \
      >/dev/null 2>&1; then
      ready=true
      break
    fi
    if ! kill -0 "$guest_pid" 2>/dev/null; then
      break
    fi
    sleep 1
  done
  if [[ $ready != true ]]; then
    printf 'Guest OpenVSCode test did not reach browser-ready state (%s).\n' "$runtime" >&2
    status=1
  else
    failure_stage=tunnel
    nice -n 19 taskset -c 2 ssh -F /dev/null -N -o BatchMode=yes \
      -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
      -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$vm_root/known_hosts" \
      -i "$vm_root/id_ed25519" -p "$vm_ssh_port" \
      -L "127.0.0.1:$host_https_port:127.0.0.1:8443" root@127.0.0.1 \
      >"$tunnel_log" 2>&1 &
    tunnel_pid=$!

    local tunnel_ready=false
    for _ in $(seq 1 60); do
      if ! kill -0 "$tunnel_pid" 2>/dev/null; then
        break
      fi
      if curl --fail --silent --show-error --insecure \
        --resolve "dashboard.homekhelper.test:$host_https_port:127.0.0.1" \
        "$dashboard_origin/api/v1/health" --output /dev/null 2>/dev/null; then
        tunnel_ready=true
        break
      fi
      sleep 1
    done
    if [[ $tunnel_ready != true ]]; then
      printf 'Loopback SSH tunnel did not serve guest Caddy HTTPS (%s).\n' "$runtime" >&2
      status=1
    else
      failure_stage=browser
      if nice -n 19 taskset -c 2 env \
        HOMEKHELPER_CHROMIUM=/usr/bin/chromium \
        HOMEKHELPER_OPENVSCODE_E2E_DASHBOARD_ORIGIN="$dashboard_origin" \
        HOMEKHELPER_OPENVSCODE_E2E_RUNTIME="$runtime" \
        HOMEKHELPER_OPENVSCODE_E2E_PASSWORD="$admin_password" \
        HOMEKHELPER_OPENVSCODE_E2E_GUEST_SSH_PORT="$vm_ssh_port" \
        HOMEKHELPER_OPENVSCODE_E2E_GUEST_SSH_KEY="$vm_root/id_ed25519" \
        HOMEKHELPER_OPENVSCODE_E2E_GUEST_KNOWN_HOSTS="$vm_root/known_hosts" \
        python3 tools/openvscode_browser_vm_e2e.py >"$browser_log" 2>&1; then
        status=0
      else
        status=$?
      fi
    fi
  fi

  if [[ $status == 0 ]]; then
    guest_ssh "printf passed > /run/homekhelper/openvscode-host-client.done"
  else
    guest_ssh "printf 'failed:%s' '$failure_stage' > /run/homekhelper/openvscode-host-client.done" \
      >/dev/null 2>&1 || true
    cat "$guest_output" >&2 || true
    if [[ -f $tunnel_log ]]; then
      cat "$tunnel_log" >&2 || true
    fi
    if [[ -s $browser_log ]]; then
      printf 'OpenVSCode browser client failed during %s; sanitized error follows:\n' \
        "$failure_stage" >&2
      sed -E \
        -e 's#([?&][^&=]*(token|ticket|secret|password|csrf|key)=)[^&[:space:]\"]*#\1[REDACTED]#Ig' \
        -e 's#("[^"]*(token|ticket|secret|password|csrf|authorization|credential|key)"[[:space:]]*:[[:space:]]*")[^"]*"#\1[REDACTED]"#Ig' \
        -e 's/(authorization[=:][[:space:]]*bearer[[:space:]]+)[^[:space:],"]+/\1[REDACTED]/Ig' \
        -e 's/((token|ticket|secret|password|csrf|authorization|credential|key)([=:])[[:space:]]*)[^[:space:],"]+/\1[REDACTED]/Ig' \
        -e 's#(^|[=[:space:]\"])(/[[:alnum:]_.@+-]+){2,}#\1[PATH]#g' \
        "$browser_log" | tail -c 8192 >&2 || true
    fi
  fi
  cleanup_openvscode_host_client
  if wait "$guest_pid"; then
    guest_status=0
  else
    guest_status=$?
  fi
  trap - RETURN
  if (( status != 0 || guest_status != 0 )); then
    printf 'OpenVSCode host/guest E2E failed (runtime=%s host=%s guest=%s).\n' \
      "$runtime" "$status" "$guest_status" >&2
    return 1
  fi
  printf 'OpenVSCode separate-host Chromium/CDP E2E passed (%s).\n' "$runtime"
}

for runtime in docker podman; do
  run_openvscode_host_client "$runtime"
done
unset admin_password

printf '%s\n' 'Disposable Docker/Podman Caddy, OpenVSCode helper, API, browser, and idle lifecycle E2Es passed.'
