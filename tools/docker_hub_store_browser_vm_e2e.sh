#!/usr/bin/env bash
# Run the Docker Hub App Store through a real Chromium UI in the disposable Debian guest.
set -euo pipefail

readonly root_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly password_file="${HOMEKHELPER_DOCKER_HUB_ADMIN_PASSWORD_FILE:-${vm_root}/.integration-admin-password}"
readonly guest_script="/run/homekhelper-docker-hub-browser-${$}.py"
readonly test_daemon="${HOMEKHELPER_DOCKER_HUB_TEST_DAEMON:-}"
readonly guest_test_daemon="/usr/local/libexec/homekhelperd-docker-hub-test-${$}"
readonly guest_fixture="/run/homekhelper-docker-hub-fixture-${$}.py"
readonly fixture_unit="homekhelper-docker-hub-fixture-${$}"
readonly fixture_override="/etc/systemd/system/homekhelperd.service.d/docker-hub-fixture-${$}.conf"
fixture_mode=false

if [[ -n $test_daemon ]]; then
  [[ -f $test_daemon && -x $test_daemon ]] || {
    printf 'Test daemon binary is missing or not executable: %s\n' "$test_daemon" >&2
    exit 2
  }
  fixture_mode=true
fi

[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
  printf '%s\n' 'Docker Hub browser E2E allows SSH only through the disposable VM loopback forward.' >&2
  exit 2
}
[[ -r $ssh_key && -r $known_hosts ]] || {
  printf 'The prepared VM is missing under %s.\n' "$vm_root" >&2
  exit 2
}

ssh_vm() {
  ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}
scp_vm() {
  scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$known_hosts" -i "$ssh_key" -P "$ssh_port" "$@"
}
cleanup_guest_script() {
  ssh_vm "python3 -c 'from pathlib import Path; Path(\"$guest_script\").unlink(missing_ok=True)'" \
    >/dev/null 2>&1 || true
}
cleanup_guest_fixture() {
  if "$fixture_mode"; then
    ssh_vm "systemctl stop '$fixture_unit.service' >/dev/null 2>&1 || true; rm -f -- '$fixture_override' '$guest_test_daemon' '$guest_fixture'; systemctl daemon-reload; systemctl restart homekhelperd.service" \
      >/dev/null 2>&1 || true
  fi
}
cleanup_guest_live() {
  if ! "$fixture_mode"; then
    ssh_vm "rm -f -- /etc/systemd/system/homekhelperd.service.d/docker-hub-browser-e2e.conf; systemctl daemon-reload; systemctl restart homekhelperd.service" \
      >/dev/null 2>&1 || true
  fi
}
cleanup() {
  cleanup_guest_fixture
  cleanup_guest_live
  cleanup_guest_script
}
trap cleanup EXIT

if [[ ! -s $password_file ]]; then
  (umask 077 && openssl rand -hex 32 | tr -d '\n' > "$password_file")
fi
readonly password_base64="$(base64 < "$password_file" | tr -d '\n')"

if "$fixture_mode"; then
  scp_vm "$test_daemon" "$ssh_target:$guest_test_daemon"
  scp_vm "$root_directory/tools/docker_hub_store_fixture_server.py" \
    "$ssh_target:$guest_fixture"
fi

# Prepare only the disposable guest. Fixture mode uses loopback HTTP and an image that must
# already be cached; normal mode retains the live Docker Hub scenario.
ssh_vm "HOMEKHELPER_TEST_PASSWORD_B64='$password_base64' HOMEKHELPER_DOCKER_HUB_FIXTURE_MODE='$fixture_mode' HOMEKHELPER_DOCKER_HUB_TEST_DAEMON='$guest_test_daemon' HOMEKHELPER_DOCKER_HUB_FIXTURE='$guest_fixture' HOMEKHELPER_DOCKER_HUB_FIXTURE_UNIT='$fixture_unit' HOMEKHELPER_DOCKER_HUB_FIXTURE_OVERRIDE='$fixture_override' bash -s" <<'REMOTE_SETUP'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if [[ $HOMEKHELPER_DOCKER_HUB_FIXTURE_MODE == true ]]; then
  for command in podman nft chromium chromedriver python3 curl systemd-run; do
    command -v "$command" >/dev/null 2>&1 || {
      printf 'Offline Docker Hub fixture requires cached guest command: %s\n' "$command" >&2
      exit 1
    }
  done
  python3 -c 'import selenium' >/dev/null
else
  missing_prerequisite=false
  for command in podman nft chromium chromedriver curl systemd-run python3; do
    if ! command -v "$command" >/dev/null 2>&1; then
      missing_prerequisite=true
    fi
  done
  if [[ ! -x /usr/lib/podman/aardvark-dns ]]; then
    missing_prerequisite=true
  fi
  if ! python3 -c 'import selenium' >/dev/null 2>&1; then
    missing_prerequisite=true
  fi
  if [[ $missing_prerequisite == true ]]; then
    apt_uris=''
    verified_apt_source=false
    for source_file in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
      [[ -f $source_file ]] || continue
      source_uris="$(awk '
        /^URIs:/ { sub(/^URIs:[[:space:]]*/, ""); print }
        $1 == "deb" { print $3 }
      ' "$source_file" | tr ' ' '\n')"
      if [[ -n $(printf '%s' "$source_uris" | tr -d '\n[:space:]') ]]; then
        verified_apt_source=true
      fi
      apt_uris+=$'\n'"$source_uris"
    done
    if [[ $verified_apt_source != true ]]; then
      printf '%s\n' 'Cannot verify HTTPS-only APT repositories because no sources were found.' >&2
      exit 1
    fi
    while IFS= read -r uri; do
      [[ -n $uri ]] || continue
      case "$uri" in
        https://*) ;;
        mirror+file://*)
          mirror_file="${uri#mirror+file://}"
          [[ -f $mirror_file ]] || {
            printf 'Cannot verify HTTPS-only APT mirror: %s\n' "$uri" >&2
            exit 1
          }
          while IFS= read -r mirror_uri; do
            [[ -z $mirror_uri || $mirror_uri == https://* ]] || {
              printf 'Refusing package install because APT mirror is not HTTPS: %s\n' "$mirror_uri" >&2
              exit 1
            }
          done < "$mirror_file"
          ;;
        *)
          printf 'Refusing package install because APT source is not HTTPS: %s\n' "$uri" >&2
          exit 1
          ;;
      esac
    done <<< "$apt_uris"
    apt-get update --quiet
    apt-get install --yes --quiet podman nftables aardvark-dns chromium chromium-driver python3-selenium curl
  fi
fi
if [[ $HOMEKHELPER_DOCKER_HUB_FIXTURE_MODE == true ]]; then
  image_reference=''
  for cached_image in docker.io/library/nginx:latest docker.io/library/nginx:1.27.3-alpine \
    docker.io/library/nginx:1.27.2-alpine; do
    image_references="$(podman image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' \
      "$cached_image" 2>/dev/null || true)"
    image_reference="$(printf '%s\n' "$image_references" | awk \
      '/^docker\.io\/library\/nginx@sha256:[0-9a-f]{64}$/ { print; exit }')"
    [[ -z $image_reference ]] || break
  done
  [[ -n $image_reference ]] || {
    printf '%s\n' 'Offline Docker Hub fixture requires the exact digest-pinned nginx image to be cached in Podman.' >&2
    exit 1
  }
  image_digest="${image_reference#*@}"
  install --directory --mode 0755 /usr/local/libexec /etc/systemd/system/homekhelperd.service.d
  install --owner root --group root --mode 0755 "$HOMEKHELPER_DOCKER_HUB_TEST_DAEMON" \
    "$HOMEKHELPER_DOCKER_HUB_TEST_DAEMON.installed"
  mv -- "$HOMEKHELPER_DOCKER_HUB_TEST_DAEMON.installed" \
    "/usr/local/libexec/homekhelperd-docker-hub-test-$$"
  chown root:root "$HOMEKHELPER_DOCKER_HUB_FIXTURE"
  chmod 0644 "$HOMEKHELPER_DOCKER_HUB_FIXTURE"
  systemd-run --quiet --collect --unit="$HOMEKHELPER_DOCKER_HUB_FIXTURE_UNIT" \
    /usr/bin/python3 "$HOMEKHELPER_DOCKER_HUB_FIXTURE" --digest "$image_digest"
  printf '[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\nEnvironment=HOMEKHELPER_DOCKER_HUB_TEST_BASE_URL=http://127.0.0.1:18087/\nExecStart=\nExecStart=/usr/local/libexec/homekhelperd-docker-hub-test-%s\n' \
    "${HOMEKHELPER_DOCKER_HUB_FIXTURE_UNIT##*-}" > "$HOMEKHELPER_DOCKER_HUB_FIXTURE_OVERRIDE"
  chmod 0644 "$HOMEKHELPER_DOCKER_HUB_FIXTURE_OVERRIDE"
fi
if [[ $HOMEKHELPER_DOCKER_HUB_FIXTURE_MODE != true ]]; then
  install --directory --mode 0755 /etc/systemd/system/homekhelperd.service.d
  printf '%s\n' '[Service]' 'Environment=HOMEKHELPER_PODMAN_RUNTIME=true' \
    > /etc/systemd/system/homekhelperd.service.d/docker-hub-browser-e2e.conf
fi
systemctl daemon-reload
systemctl restart homekhelperd.service
for attempt in $(seq 1 30); do
  if curl --fail --silent --show-error --connect-timeout 1 --max-time 2 \
    http://127.0.0.1:9080/api/v1/health >/dev/null 2>&1; then break; fi
  sleep 1
done
curl --fail --silent --show-error http://127.0.0.1:9080/api/v1/health >/dev/null
password="$(printf '%s' "$HOMEKHELPER_TEST_PASSWORD_B64" | base64 --decode)"
payload="$(python3 -c 'import json,sys; print(json.dumps({"username":"integration-admin","display_name":"Integration Administrator","password":sys.argv[1]}))' "$password")"
status="$(curl --silent --show-error --output /run/homekhelper-bootstrap-response.json \
  --write-out '%{http_code}' --header 'content-type: application/json' --data "$payload" \
  http://127.0.0.1:9080/api/v1/auth/bootstrap)"
if [[ $status == 201 ]]; then
  printf '%s\n' 'Created the integration administrator in the disposable VM.'
elif [[ $status == 400 ]]; then
  login_status="$(curl --silent --show-error --output /run/homekhelper-login-response.json \
    --write-out '%{http_code}' --header 'content-type: application/json' --data "$payload" \
    http://127.0.0.1:9080/api/v1/auth/login)"
  if [[ $login_status != 200 && $HOMEKHELPER_DOCKER_HUB_FIXTURE_MODE == true ]]; then
    printf '%s' "$password" | /usr/bin/homectl recovery reset-password integration-admin \
      --state-path /var/lib/homekhelper/homekhelper.db \
      --i-understand-this-resets-local-access >/dev/null
    login_status="$(curl --silent --show-error --output /run/homekhelper-login-response.json \
      --write-out '%{http_code}' --header 'content-type: application/json' --data "$payload" \
      http://127.0.0.1:9080/api/v1/auth/login)"
  fi
  [[ $login_status == 200 ]] || { printf 'Existing integration account login failed: HTTP %s\n' "$login_status" >&2; exit 1; }
else
  printf 'Unexpected administrator bootstrap status: HTTP %s\n' "$status" >&2
  cat /run/homekhelper-bootstrap-response.json >&2
  exit 1
fi
REMOTE_SETUP

scp_vm "$root_directory/tools/docker_hub_store_browser_vm_e2e.py" \
  "$ssh_target:$guest_script"
ssh_vm "chmod 0700 '$guest_script'; HOMEKHELPER_UI_PASSWORD=\$(printf '%s' '$password_base64' | base64 --decode) python3 '$guest_script'"
