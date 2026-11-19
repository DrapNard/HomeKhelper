#!/usr/bin/env bash
# Exercise Docker or Podman deployment and stack controls through the real browser UI, then prove
# that a published Caddy route follows an edited live container port in the disposable VM.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly offline_mode="${HOMEKHELPER_VM_OFFLINE:-1}"
readonly allow_external_network="${HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK:-0}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"
readonly runtime="${HOMEKHELPER_UI_CONTAINER_RUNTIME:-docker}"
case "$runtime" in
docker|podman) ;;
*)
    printf '%s\n' 'HOMEKHELPER_UI_CONTAINER_RUNTIME must be docker or podman' >&2
    exit 2
    ;;
esac
[[ $offline_mode == 0 || $offline_mode == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_OFFLINE must be 0 or 1' >&2
    exit 2
}
[[ $allow_external_network == 0 || $allow_external_network == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK must be 0 or 1' >&2
    exit 2
}
if [[ $offline_mode == 0 && $allow_external_network != 1 ]]; then
    printf '%s\n' 'External guest access requires HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1.' >&2
    exit 2
fi
if [[ $offline_mode == 0 ]]; then
    printf '%s\n' \
        'WARNING: guest apt operations and Docker/Podman pulls may contact configured Debian mirrors and public OCI registries.' >&2
fi

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -P "$ssh_port" tools/ui_browser_vm_e2e.py \
    "$ssh_target:/tmp/homekhelper-ui-browser-e2e.py"

{
printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD"
cat <<'REMOTE'
set -euo pipefail
trap 'status=$?; printf "Container UI VM E2E failed at remote line %s (status %s): %s\\n" "$LINENO" "$status" "$BASH_COMMAND" >&2; exit "$status"' ERR

readonly runtime="${HOMEKHELPER_E2E_RUNTIME:?missing runtime}"
readonly offline_mode="${HOMEKHELPER_VM_OFFLINE:-1}"
readonly allow_external_network="${HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK:-0}"
[[ $offline_mode == 0 || $offline_mode == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_VM_OFFLINE must be 0 or 1' >&2
  exit 2
}
[[ $allow_external_network == 0 || $allow_external_network == 1 ]] || {
  printf '%s\n' 'HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK must be 0 or 1' >&2
  exit 2
}
if [[ $offline_mode == 0 && $allow_external_network != 1 ]]; then
  printf '%s\n' 'External guest access requires HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1.' >&2
  exit 2
fi
if [[ $offline_mode == 0 ]]; then
  printf '%s\n' \
    'WARNING: guest apt operations and Docker/Podman pulls may contact configured Debian mirrors and public OCI registries.' >&2
fi
readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/${runtime}-ui-e2e.conf"
# The UI deliberately has no arbitrary command field. Use an image whose declared default process
# remains alive so this browser flow verifies a real deployed service rather than a short-lived
# shell utility.
readonly image='docker.io/library/nginx:1.27.2-alpine'
readonly update_image='docker.io/library/nginx:1.27.3-alpine'
readonly cookie_password="${HOMEKHELPER_E2E_PASSWORD:?missing test administrator password}"
for port in 28480 28481 28482 28483 28484 28485; do
  if ss -Hltn "sport = :$port" | grep --quiet .; then
    printf 'Refusing to use guest TCP port %s for the isolated deployment-edit test.\n' "$port" >&2
    exit 1
  fi
done

export DEBIAN_FRONTEND=noninteractive
if test "$runtime" = docker; then
  runtime_package='docker.io'
else
  runtime_package='podman'
fi
if test "$offline_mode" = 1; then
  for executable in "$runtime" /usr/bin/docker-registry /usr/bin/chromium /usr/bin/caddy; do
    command -v "$executable" >/dev/null || {
  printf 'offline container UI E2E requires preinstalled executable: %s\n' "$executable" >&2
      exit 2
    }
  done
  if test "$runtime" = docker; then
    systemctl start docker.service
  fi
else
  apt-get update --quiet
  if ! dpkg-query -s docker-registry >/dev/null 2>&1; then
    policy_created=0
    if ! test -e /usr/sbin/policy-rc.d; then
      printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
      chmod 0755 /usr/sbin/policy-rc.d
      policy_created=1
    fi
    cleanup_policy() {
      if test "$policy_created" = 1; then rm -f /usr/sbin/policy-rc.d; fi
    }
    trap cleanup_policy EXIT
    apt-get install --yes --quiet docker-registry
    cleanup_policy
    trap - EXIT
  fi
  apt-get install --yes --quiet "$runtime_package" chromium
fi
if test "$runtime" = podman; then
  missing_runtime_packages=()
  command -v nft >/dev/null 2>&1 || missing_runtime_packages+=(nftables)
  test -x /usr/lib/podman/aardvark-dns || missing_runtime_packages+=(aardvark-dns)
  if ((${#missing_runtime_packages[@]} > 0)); then
    if test "$offline_mode" = 1; then
      printf 'offline Podman UI E2E requires runtime packages: %s\n' \
        "${missing_runtime_packages[*]}" >&2
      exit 2
    fi
    apt-get install --yes --quiet "${missing_runtime_packages[@]}"
  fi
fi
if systemctl is-active --quiet docker-registry.service; then
  printf '%s\n' 'Refusing to use the test registry port while the packaged registry service is active.' >&2
  exit 1
fi
systemctl disable docker-registry.service >/dev/null 2>&1 || true
if test "$runtime" = docker; then
  systemctl enable --now docker.service
fi
if ! "$runtime" image inspect "$image" >/dev/null 2>&1; then
  if test "$offline_mode" = 1; then
    printf 'offline container UI E2E requires preloaded image: %s\n' "$image" >&2
    exit 2
  fi
  "$runtime" pull --quiet "$image"
fi
image_digest=$("$runtime" image inspect --format '{{index .RepoDigests 0}}' "$image")
test -n "$image_digest"
if ! "$runtime" image inspect "$update_image" >/dev/null 2>&1; then
  if test "$offline_mode" = 1; then
    printf 'offline container UI E2E requires preloaded image: %s\n' "$update_image" >&2
    exit 2
  fi
  "$runtime" pull --quiet "$update_image"
fi
update_image_digest=$("$runtime" image inspect --format '{{index .RepoDigests 0}}' "$update_image")
test -n "$update_image_digest"

readonly podman_insecure_config='/etc/containers/registries.conf.d/homekhelper-ui-e2e.conf'
if test "$runtime" = podman && test -e "$podman_insecure_config"; then
  printf '%s\n' 'Refusing to overwrite an existing Podman registry policy file.' >&2
  exit 1
fi

# Keep the registry process and its HTTP listener on guest loopback only. The deliberately broken
# entrypoint produces a valid digest that reaches runtime start, allowing the UI rollback path to
# be tested after the previous workload has already been replaced.
if ss -Hltn 'sport = :5000' | grep --quiet .; then
  printf '%s\n' 'Refusing to bind the disposable test registry: guest TCP port 5000 is already in use.' >&2
  exit 1
fi
registry_root=$(mktemp -d /tmp/homekhelper-container-ui-registry.XXXXXX)
registry_config="$registry_root/config.yml"
cat > "$registry_config" <<REGISTRY
version: 0.1
log:
  level: error
  fields:
    service: homekhelper-ui-e2e
storage:
  filesystem:
    rootdirectory: $registry_root/data
http:
  addr: 127.0.0.1:5000
REGISTRY
install --directory --mode 0700 "$registry_root/data"
nohup /usr/bin/docker-registry serve "$registry_config" > "$registry_root/registry.log" 2>&1 < /dev/null &
registry_pid=$!
setup_complete=0
podman_config_created=0
caddy_state_root=''
caddy_original_active=false
caddy_originally_installed=false
caddyfile_existed=false
caddy_include_existed=false
caddy_override_existed=false
caddy_policy_created=0
readonly caddyfile='/etc/caddy/Caddyfile'
readonly caddy_include='/etc/caddy/Caddyfile.d/homekhelper.caddy'
readonly caddy_override_file="$override_directory/${runtime}-ui-e2e.conf"
restore_caddy_state() {
  test -n "$caddy_state_root" || return 0
  if test "$caddy_policy_created" = 1; then rm -f -- /usr/sbin/policy-rc.d; fi
  if test "$caddyfile_existed" = true; then
    cp --preserve=mode,ownership,timestamps "$caddy_state_root/Caddyfile" "$caddyfile"
  else
    rm -f -- "$caddyfile"
  fi
  if test "$caddy_include_existed" = true; then
    install --directory --mode 0755 /etc/caddy/Caddyfile.d
    cp --preserve=mode,ownership,timestamps "$caddy_state_root/homekhelper.caddy" "$caddy_include"
  else
    rm -f -- "$caddy_include"
  fi
  if test "$caddy_override_existed" = true; then
    cp --preserve=mode,ownership,timestamps "$caddy_state_root/runtime-override.conf" "$caddy_override_file"
  else
    rm -f -- "$caddy_override_file"
  fi
  rmdir "$override_directory" 2>/dev/null || true
  systemctl daemon-reload
  if test "$caddy_original_active" = true && test "$caddy_originally_installed" = true; then
    systemctl restart caddy.service || true
  else
    systemctl stop caddy.service || true
  fi
  if test "$caddy_originally_installed" = false; then
    apt-get purge --yes --quiet caddy || true
  fi
  rmdir /etc/caddy/Caddyfile.d 2>/dev/null || true
  rm -rf -- "$caddy_state_root"
  caddy_state_root=''
}
cleanup_registry_setup() {
  if test "$setup_complete" != 1; then
    kill "$registry_pid" 2>/dev/null || true
    if test "$podman_config_created" = 1; then rm -f "$podman_insecure_config"; fi
    case "$registry_root" in
      /tmp/homekhelper-container-ui-registry.*) rm -rf -- "$registry_root" ;;
      *) printf '%s\n' 'Refusing to remove unexpected registry path during setup cleanup.' >&2 ;;
    esac
    restore_caddy_state
    systemctl restart homekhelperd.service || true
  fi
}
trap cleanup_registry_setup EXIT
for port in 443 18080; do
  if ss -Hltn "sport = :$port" | grep --quiet .; then
    printf 'Refusing to use guest TCP port %s for the Caddy route-edit test.\n' "$port" >&2
    exit 1
  fi
done
caddy_original_active=$(systemctl is-active --quiet caddy.service && printf true || printf false)
caddy_originally_installed=$(dpkg-query -s caddy >/dev/null 2>&1 && printf true || printf false)
caddyfile_existed=$(test -e "$caddyfile" && printf true || printf false)
caddy_include_existed=$(test -e "$caddy_include" && printf true || printf false)
caddy_override_existed=$(test -e "$caddy_override_file" && printf true || printf false)
for path in "$caddyfile" "$caddy_include" "$caddy_override_file"; do
  if test -L "$path"; then
    printf 'Refusing to replace symlinked guest Caddy state: %s\n' "$path" >&2
    exit 1
  fi
done
caddy_state_root=$(mktemp -d /tmp/homekhelper-container-ui-caddy.XXXXXX)
if test "$caddyfile_existed" = true; then
  cp --preserve=mode,ownership,timestamps "$caddyfile" "$caddy_state_root/Caddyfile"
fi
if test "$caddy_include_existed" = true; then
  cp --preserve=mode,ownership,timestamps "$caddy_include" "$caddy_state_root/homekhelper.caddy"
fi
if test "$caddy_override_existed" = true; then
  cp --preserve=mode,ownership,timestamps "$caddy_override_file" "$caddy_state_root/runtime-override.conf"
fi
if test "$caddy_originally_installed" = false; then
  caddy_policy_created=0
  if ! test -e /usr/sbin/policy-rc.d; then
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
    chmod 0755 /usr/sbin/policy-rc.d
    caddy_policy_created=1
  fi
  if test "$offline_mode" = 1; then
    printf '%s\n' 'offline container UI E2E requires Caddy preinstalled.' >&2
    exit 2
  fi
  apt-get install --yes --quiet caddy
  if test "$caddy_policy_created" = 1; then rm -f /usr/sbin/policy-rc.d; caddy_policy_created=0; fi
fi
systemctl stop caddy.service || true
install --directory --mode 0755 /etc/caddy/Caddyfile.d
cat > "$caddyfile" <<'CADDYFILE'
{
  auto_https disable_redirects
}

127.0.0.1:18080 {
  respond "HomeKhelper container route E2E"
}

import /etc/caddy/Caddyfile.d/homekhelper.caddy
CADDYFILE
printf '# HomeKhelper managed include\n' > "$caddy_include"
chmod 0644 "$caddy_include"
if test "$runtime" = podman; then
  install --directory --mode 0755 /etc/containers/registries.conf.d
  cat > "$podman_insecure_config" <<'REGISTRIES'
[[registry]]
location = "localhost:5000"
insecure = true
REGISTRIES
  podman_config_created=1
fi
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  curl --fail --silent http://127.0.0.1:5000/v2/ >/dev/null && break
  sleep 1
done
curl --fail --silent http://127.0.0.1:5000/v2/ >/dev/null
build_context="$registry_root/context"
install --directory --mode 0700 "$build_context"
cat > "$build_context/Dockerfile" <<'DOCKERFILE'
FROM docker.io/library/nginx:1.27.2-alpine
ENTRYPOINT ["/homekhelper-e2e-missing-entrypoint"]
DOCKERFILE
rollback_tag='localhost:5000/homekhelper/start-failure:1'
"$runtime" build --tag "$rollback_tag" "$build_context"
if test "$runtime" = podman; then
  podman push --tls-verify=false --digestfile "$registry_root/rollback.digest" "$rollback_tag"
  rollback_digest=$(cat "$registry_root/rollback.digest")
  if ! [[ "$rollback_digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
    printf '%s\n' 'Podman did not return a valid registry manifest digest.' >&2
    exit 1
  fi
  rollback_image="localhost:5000/homekhelper/start-failure@$rollback_digest"
else
  docker push "$rollback_tag"
  rollback_image=$(docker image inspect --format '{{index .RepoDigests 0}}' "$rollback_tag")
fi
test -n "$rollback_image"

install --directory --mode 0755 "$override_directory"
if test "$runtime" = docker; then
  printf '[Service]\nEnvironment=HOMEKHELPER_DOCKER_RUNTIME=true\nEnvironment=HOMEKHELPER_CADDY_RUNTIME=true\n' > "$override_file"
else
  printf '[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\nEnvironment=HOMEKHELPER_CADDY_RUNTIME=true\n' > "$override_file"
fi
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service
systemctl start caddy.service
systemctl is-active --quiet caddy.service

for attempt in 1 2 3 4 5; do
  curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null && break
  sleep 1
done
curl --fail --silent http://127.0.0.1:9080/api/v1/health >/dev/null

install --mode 0600 /dev/null /tmp/homekhelper-ui-container-input
printf '%s\n%s\n%s\n%s\n%s\n' "$cookie_password" "$image_digest" "$update_image_digest" "$rollback_image" "$registry_pid" > /tmp/homekhelper-ui-container-input
printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' "$registry_root" "$caddy_state_root" "$caddy_original_active" "$caddy_originally_installed" "$caddyfile_existed" "$caddy_include_existed" "$caddy_override_existed" >> /tmp/homekhelper-ui-container-input
setup_complete=1
trap - EXIT
REMOTE
} | ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "HOMEKHELPER_E2E_RUNTIME='$runtime' HOMEKHELPER_VM_OFFLINE='$offline_mode' HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK='$allow_external_network' bash -c 'IFS= read -r -d \"\" HOMEKHELPER_E2E_PASSWORD; export HOMEKHELPER_E2E_PASSWORD HOMEKHELPER_E2E_RUNTIME HOMEKHELPER_VM_OFFLINE HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK; exec bash -s'"

# Read only the pinned image digests on the VM. The administrator password was consumed from the
# first SSH stream and stays guest-local from this point onward.
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$ssh_known_hosts" \
    -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "HOMEKHELPER_E2E_RUNTIME='$runtime' bash -s" <<'REMOTE'
set -euo pipefail
trap 'status=$?; printf "Container UI route VM E2E failed at remote line %s (status %s): %s\\n" "$LINENO" "$status" "$BASH_COMMAND" >&2; exit "$status"' ERR
readonly runtime="${HOMEKHELPER_E2E_RUNTIME:?missing runtime}"
IFS= read -r password < /tmp/homekhelper-ui-container-input
IFS= read -r image < <(sed -n '2p' /tmp/homekhelper-ui-container-input)
IFS= read -r update_image < <(sed -n '3p' /tmp/homekhelper-ui-container-input)
IFS= read -r rollback_image < <(sed -n '4p' /tmp/homekhelper-ui-container-input)
IFS= read -r registry_pid < <(sed -n '5p' /tmp/homekhelper-ui-container-input)
IFS= read -r registry_root < <(sed -n '6p' /tmp/homekhelper-ui-container-input)
IFS= read -r caddy_state_root < <(sed -n '7p' /tmp/homekhelper-ui-container-input)
IFS= read -r caddy_original_active < <(sed -n '8p' /tmp/homekhelper-ui-container-input)
IFS= read -r caddy_originally_installed < <(sed -n '9p' /tmp/homekhelper-ui-container-input)
IFS= read -r caddyfile_existed < <(sed -n '10p' /tmp/homekhelper-ui-container-input)
IFS= read -r caddy_include_existed < <(sed -n '11p' /tmp/homekhelper-ui-container-input)
IFS= read -r caddy_override_existed < <(sed -n '12p' /tmp/homekhelper-ui-container-input)
rm -f /tmp/homekhelper-ui-container-input
proxy_probe_pid=''
proxy_probe_result=''
proxy_cookie_jar=''
cleanup() {
  if test -n "$proxy_probe_pid"; then
    kill "$proxy_probe_pid" 2>/dev/null || true
    wait "$proxy_probe_pid" 2>/dev/null || true
  fi
  if test -n "$proxy_cookie_jar"; then rm -f -- "$proxy_cookie_jar"; fi
  "$runtime" rm --force browser-ui-container-e2e >/dev/null 2>&1 || true
  "$runtime" network rm browser-ui-container-network-e2e >/dev/null 2>&1 || true
  "$runtime" image rm localhost:5000/homekhelper/start-failure:1 >/dev/null 2>&1 || true
  if test "$runtime" = podman; then rm -f /etc/containers/registries.conf.d/homekhelper-ui-e2e.conf; fi
  if curl --silent --fail http://127.0.0.1:9080/api/v1/health >/dev/null 2>&1; then
    cleanup_jar=$(mktemp)
    cleanup_login=$(printf '%s' "$password" | python3 -c 'import json,sys; print(json.dumps({"username":"integration-admin","password":sys.stdin.read()}))')
    cleanup_response=$(curl --silent --show-error --cookie-jar "$cleanup_jar" \
      --header 'content-type: application/json' --data "$cleanup_login" \
      http://127.0.0.1:9080/api/v1/auth/login 2>/dev/null || true)
    cleanup_csrf=$(printf '%s' "$cleanup_response" | python3 -c \
      'import json,sys; print(json.load(sys.stdin).get("csrf_token", ""))' 2>/dev/null || true)
    if test -n "$cleanup_csrf"; then
      curl --silent --show-error --cookie "$cleanup_jar" --header "x-csrf-token: $cleanup_csrf" \
        --header 'content-type: application/json' --data '{"id":"container-ui-proxy-e2e"}' \
        http://127.0.0.1:9080/api/v1/plugins/vpn.reverse-proxy/operations/remove >/dev/null 2>&1 || true
      curl --silent --show-error --cookie "$cleanup_jar" --header "x-csrf-token: $cleanup_csrf" \
        --header 'content-type: application/json' --data '{}' \
        http://127.0.0.1:9080/api/v1/plugins/vpn.reverse-proxy.caddy/operations/apply >/dev/null 2>&1 || true
    fi
    rm -f -- "$cleanup_jar"
  fi
  if test -n "$proxy_probe_result"; then rm -f -- "$proxy_probe_result"; fi
  kill "$registry_pid" 2>/dev/null || true
  case "$registry_root" in
    /tmp/homekhelper-container-ui-registry.*) rm -rf -- "$registry_root" ;;
    *) printf '%s\n' 'Refusing to remove unexpected registry path during test cleanup.' >&2 ;;
  esac
  if test "$caddyfile_existed" = true; then
    cp --preserve=mode,ownership,timestamps "$caddy_state_root/Caddyfile" /etc/caddy/Caddyfile
  else
    rm -f -- /etc/caddy/Caddyfile
  fi
  if test "$caddy_include_existed" = true; then
    cp --preserve=mode,ownership,timestamps "$caddy_state_root/homekhelper.caddy" /etc/caddy/Caddyfile.d/homekhelper.caddy
  else
    rm -f -- /etc/caddy/Caddyfile.d/homekhelper.caddy
  fi
  if test "$caddy_override_existed" = true; then
    cp --preserve=mode,ownership,timestamps "$caddy_state_root/runtime-override.conf" "/etc/systemd/system/homekhelperd.service.d/${runtime}-ui-e2e.conf"
  else
    rm -f -- "/etc/systemd/system/homekhelperd.service.d/${runtime}-ui-e2e.conf"
  fi
  rmdir /etc/caddy/Caddyfile.d 2>/dev/null || true
  rm -rf -- "$caddy_state_root"
  rmdir /etc/systemd/system/homekhelperd.service.d 2>/dev/null || true
  systemctl daemon-reload
  if test "$caddy_original_active" = true && test "$caddy_originally_installed" = true; then
    systemctl restart caddy.service || true
  else
    systemctl stop caddy.service || true
  fi
  if test "$caddy_originally_installed" = false; then apt-get purge --yes --quiet caddy || true; fi
  systemctl restart homekhelperd.service || true
}
trap cleanup EXIT
proxy_cookie_jar=$(mktemp)
proxy_login_body=$(printf '%s' "$password" | python3 -c \
  'import json,sys; print(json.dumps({"username":"integration-admin","password":sys.stdin.read()}))')
proxy_login=$(curl --fail --silent --show-error --cookie-jar "$proxy_cookie_jar" \
  --header 'content-type: application/json' --data "$proxy_login_body" \
  http://127.0.0.1:9080/api/v1/auth/login)
proxy_csrf=$(printf '%s' "$proxy_login" | python3 -c \
  'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
proxy_post() {
  curl --fail --silent --show-error --cookie "$proxy_cookie_jar" \
    --header "x-csrf-token: $proxy_csrf" --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/$1"
}
proxy_post 'vpn.reverse-proxy/operations/remove' '{"id":"container-ui-proxy-e2e"}' >/dev/null 2>&1 || true
proxy_post 'vpn.reverse-proxy/operations/upsert' \
  '{"id":"container-ui-proxy-e2e","app_id":"browser-ui-container-e2e","hostname":"container-ui-proxy-e2e.example.test","bind_address":"127.0.0.1","upstream_port":28480,"mode":"vpn_only","provider_id":"vpn.reverse-proxy.caddy"}' >/dev/null
proxy_post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null
grep --fixed-strings --quiet 'container-ui-proxy-e2e.example.test' /etc/caddy/Caddyfile.d/homekhelper.caddy
grep --fixed-strings --quiet 'reverse_proxy 127.0.0.1:28480' /etc/caddy/Caddyfile.d/homekhelper.caddy
proxy_probe_result=$(mktemp /tmp/homekhelper-container-ui-proxy-probe.XXXXXX)
(
  for attempt in $(seq 1 120); do
    if grep --fixed-strings --quiet 'reverse_proxy 127.0.0.1:28482' /etc/caddy/Caddyfile.d/homekhelper.caddy; then
      probe_response=$(curl --silent --insecure --resolve container-ui-proxy-e2e.example.test:443:127.0.0.1 \
        --write-out $'\n%{http_code}' https://container-ui-proxy-e2e.example.test/ 2>/dev/null || true)
      probe_status=${probe_response##*$'\n'}
      probe_body=${probe_response%$'\n'*}
      if test "$probe_status" = 200 \
          && printf '%s' "$probe_body" | grep --fixed-strings --quiet 'Welcome to nginx'; then
        printf '%s\n' 'verified' > "$proxy_probe_result"
        exit 0
      fi
    fi
    sleep 1
  done
  printf '%s\n' 'timed out waiting for the edited Caddy route to serve the live workload' > "$proxy_probe_result"
  exit 1
) >/dev/null 2>&1 &
proxy_probe_pid=$!
HOMEKHELPER_UI_PASSWORD="$password" HOMEKHELPER_UI_CONTAINER_IMAGE="$image" \
  HOMEKHELPER_UI_CONTAINER_UPDATE_IMAGE="$update_image" \
  HOMEKHELPER_UI_CONTAINER_ROLLBACK_IMAGE="$rollback_image" \
  HOMEKHELPER_UI_CONTAINER_RUNTIME="$runtime" \
  python3 /tmp/homekhelper-ui-browser-e2e.py
proxy_probe_status=0
wait "$proxy_probe_pid" || proxy_probe_status=$?
proxy_probe_pid=''
if test "$proxy_probe_status" != 0; then
  cat "$proxy_probe_result" >&2
  exit 1
fi
test "$(cat "$proxy_probe_result")" = verified
proxy_post 'vpn.reverse-proxy/operations/remove' '{"id":"container-ui-proxy-e2e"}' >/dev/null
proxy_post 'vpn.reverse-proxy.caddy/operations/apply' '{}' >/dev/null
rm -f -- "$proxy_cookie_jar"
proxy_cookie_jar=''
if grep --fixed-strings --quiet 'container-ui-proxy-e2e.example.test' /etc/caddy/Caddyfile.d/homekhelper.caddy; then
  printf '%s\n' 'Caddy retained the test route after cleanup.' >&2
  exit 1
fi
rm -f -- "$proxy_cookie_jar"
proxy_cookie_jar=''
test ! -e /var/lib/homekhelper-privileged/containers/browser-ui-container-e2e/browser-ui-data-e2e
test ! -e /var/lib/homekhelper-privileged/containers/browser-ui-container-e2e
REMOTE

printf '%s\n' 'Container browser UI VM integration test passed.'
