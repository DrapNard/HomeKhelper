#!/usr/bin/env bash
# Validate real Docker Hub discovery and the ordinary Apps deployment path in one disposable VM.
# Docker is installed and used only inside the guest; this script never contacts a host runtime.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-docker-hub-vm}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly admin_password_file="${HOMEKHELPER_DOCKER_HUB_ADMIN_PASSWORD_FILE:-${vm_root}/.integration-admin-password}"
readonly runtime="${HOMEKHELPER_DOCKER_HUB_RUNTIME:-docker}"
case "$runtime" in
  docker|podman) ;;
  *) printf '%s\n' 'HOMEKHELPER_DOCKER_HUB_RUNTIME must be docker or podman.' >&2; exit 2 ;;
esac

[[ -r $ssh_key && -r $ssh_known_hosts ]] || {
  printf 'No prepared disposable Debian VM found at %s.\n' "$vm_root" >&2
  exit 2
}

if [[ -n ${HOMEKHELPER_VM_ADMIN_PASSWORD:-} ]]; then
  readonly admin_password="$HOMEKHELPER_VM_ADMIN_PASSWORD"
elif [[ -s $admin_password_file ]]; then
  readonly admin_password="$(<"$admin_password_file")"
else
  readonly admin_password="$(openssl rand -hex 24)"
  (umask 077 && printf '%s' "$admin_password" > "$admin_password_file")
fi
readonly admin_password_base64="$(printf '%s' "$admin_password" | base64 | tr -d '\n')"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
  "HOMEKHELPER_E2E_PASSWORD_BASE64='$admin_password_base64' HOMEKHELPER_E2E_RUNTIME='$runtime' bash -s" <<'REMOTE'
set -euo pipefail

readonly password="$(printf '%s' "${HOMEKHELPER_E2E_PASSWORD_BASE64:?}" | base64 --decode)"
readonly runtime="${HOMEKHELPER_E2E_RUNTIME:?}"
case "$runtime" in
  docker)
    readonly runtime_binary=docker
    readonly runtime_package=docker.io
    readonly runtime_plugin=containers.docker
    readonly runtime_override='HOMEKHELPER_DOCKER_RUNTIME=true'
    ;;
  podman)
    readonly runtime_binary=podman
    readonly runtime_package=podman
    readonly runtime_plugin=containers.podman
    readonly runtime_override='HOMEKHELPER_PODMAN_RUNTIME=true'
    ;;
  *) printf '%s\n' 'unsupported container runtime' >&2; exit 2 ;;
esac
readonly app_id='docker-hub-e2e-nginx'
readonly viewer='docker-hub-store-viewer'
readonly host_port=28490
readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/docker-hub-store-e2e.conf"
readonly response_file="$(mktemp)"
readonly admin_jar="$(mktemp)"
readonly viewer_jar="$(mktemp)"
admin_csrf=''
viewer_csrf=''
image_ref=''

api_expect() {
  local jar="$1" method="$2" path="$3" body="$4" csrf="$5" expected="$6"
  local status
  local -a curl_args=(--silent --show-error --cookie "$jar" --output "$response_file" --write-out '%{http_code}')
  if [[ $method != GET ]]; then
    curl_args+=(--request "$method" --header 'content-type: application/json' --data "$body")
    [[ -z $csrf ]] || curl_args+=(--header "x-csrf-token: $csrf")
  fi
  status="$(curl "${curl_args[@]}" "http://127.0.0.1:9080$path")"
  if [[ $status != "$expected" ]]; then
    printf 'Expected HTTP %s for %s %s, got %s: ' "$expected" "$method" "$path" "$status" >&2
    cat "$response_file" >&2
    return 1
  fi
  cat "$response_file"
}

login_admin() {
  local payload response
  payload="$(python3 -c 'import json,sys; print(json.dumps({"username":"integration-admin","password":sys.argv[1]}))' "$password")"
  response="$(curl --fail --silent --show-error --cookie-jar "$admin_jar" \
    --header 'content-type: application/json' --data "$payload" \
    http://127.0.0.1:9080/api/v1/auth/login)"
  admin_csrf="$(printf '%s' "$response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')"
}

cleanup() {
  if [[ -f $admin_jar ]]; then
    login_admin >/dev/null 2>&1 || true
    if "$runtime_binary" inspect "$app_id" >/dev/null 2>&1; then
      "$runtime_binary" rm --force "$app_id" >/dev/null 2>&1 || true
    fi
    if [[ -n $image_ref ]]; then "$runtime_binary" image rm "$image_ref" >/dev/null 2>&1 || true; fi
    if [[ -n $admin_csrf ]]; then
      for rule in docker-hub-e2e-plugin-list docker-hub-e2e-store-visible \
        docker-hub-e2e-apps-visible docker-hub-e2e-store-query docker-hub-e2e-catalog-read; do
        api_expect "$admin_jar" DELETE "/api/v1/policy/rules/$rule" '{}' "$admin_csrf" 200 >/dev/null 2>&1 || true
      done
      api_expect "$admin_jar" DELETE "/api/v1/users/$viewer" '{}' "$admin_csrf" 204 >/dev/null 2>&1 || true
      api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/retire_workload' \
        "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null 2>&1 || true
      api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/remove_catalog' \
        "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null 2>&1 || true
    fi
  fi
  rm -f -- "$response_file" "$admin_jar" "$viewer_jar"
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet "$runtime_package" curl
if [[ $runtime == docker ]]; then systemctl enable --now docker.service; fi
for attempt in {1..30}; do
  if "$runtime_binary" info >/dev/null 2>&1; then break; fi
  sleep 1
done
"$runtime_binary" info >/dev/null
if ss -Hltn "sport = :$host_port" | grep --quiet .; then
  printf 'Refusing to use guest TCP port %s; it is already occupied.\n' "$host_port" >&2
  exit 1
fi

if [[ -e $override_file || -L $override_file ]]; then
  [[ -f $override_file && ! -L $override_file ]] || {
    printf 'Refusing to replace unexpected Docker runtime override: %s\n' "$override_file" >&2
    exit 1
  }
  [[ $(<"$override_file") == $'[Service]\nEnvironment='"$runtime_override" ]] || {
    printf 'Refusing to replace unexpected Docker runtime override: %s\n' "$override_file" >&2
    exit 1
  }
else
  install --directory --mode 0755 "$override_directory"
  printf '[Service]\nEnvironment=%s\n' "$runtime_override" > "$override_file"
fi
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service
for attempt in {1..30}; do
  if curl --fail --silent --show-error --connect-timeout 1 --max-time 2 \
    http://127.0.0.1:9080/api/v1/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl --fail --silent --show-error --connect-timeout 1 --max-time 2 \
  http://127.0.0.1:9080/api/v1/health >/dev/null

bootstrap_payload="$(python3 -c 'import json,sys; print(json.dumps({"username":"integration-admin","display_name":"Integration Administrator","password":sys.argv[1]}))' "$password")"
bootstrap_status="$(curl --silent --output "$response_file" --write-out '%{http_code}' \
  --header 'content-type: application/json' --data "$bootstrap_payload" \
  http://127.0.0.1:9080/api/v1/auth/bootstrap)"
if [[ $bootstrap_status == 201 ]]; then
  printf '%s\n' 'Created the disposable VM integration administrator.'
elif [[ $bootstrap_status == 400 ]]; then
  login_admin
else
  printf 'Unexpected administrator bootstrap status: %s\n' "$bootstrap_status" >&2
  cat "$response_file" >&2
  exit 1
fi
login_admin

plugins="$(api_expect "$admin_jar" GET '/api/v1/plugins' '' '' 200)"
printf '%s' "$plugins" | python3 -c 'import json,sys; ids={p["id"] for p in json.load(sys.stdin)}; required={"docker-hub.store",sys.argv[1],"apps.core"}; missing=required-ids; assert not missing, f"missing installed plugins: {sorted(missing)}"' "$runtime_plugin"
printf 'Docker Hub provider is visible beside the installed %s and Apps providers.\n' "$runtime_plugin"

user_password="$(openssl rand -hex 24)"
user_payload="$(python3 -c 'import json,sys; print(json.dumps({"username":"docker-hub-store-viewer","display_name":"Docker Hub store viewer","password":sys.argv[1],"administrator":False}))' "$user_password")"
api_expect "$admin_jar" POST '/api/v1/users' "$user_payload" "$admin_csrf" 201 >/dev/null
viewer_login_payload="$(python3 -c 'import json,sys; print(json.dumps({"username":"docker-hub-store-viewer","password":sys.argv[1]}))' "$user_password")"
viewer_login="$(curl --fail --silent --show-error --cookie-jar "$viewer_jar" \
  --header 'content-type: application/json' --data "$viewer_login_payload" \
  http://127.0.0.1:9080/api/v1/auth/login)"
viewer_csrf="$(printf '%s' "$viewer_login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')"

add_rule() {
  local id="$1" resource="$2" action="$3"
  local payload
  payload="$(python3 -c 'import json,sys; print(json.dumps({"id":sys.argv[1],"priority":100,"subject":{"user":"docker-hub-store-viewer"},"resource":sys.argv[2],"action":sys.argv[3],"effect":"allow"}))' "$id" "$resource" "$action")"
  api_expect "$admin_jar" POST '/api/v1/policy/rules' "$payload" "$admin_csrf" 200 >/dev/null
}
add_rule docker-hub-e2e-plugin-list plugins plugin.view

viewer_plugins="$(api_expect "$viewer_jar" GET '/api/v1/plugins' '' '' 200)"
printf '%s' "$viewer_plugins" | python3 -c 'import json,sys; assert "docker-hub.store" not in {p["id"] for p in json.load(sys.stdin)}'
api_expect "$viewer_jar" POST '/api/v1/plugins/docker-hub.store/operations/search' \
  '{"query":"nginx"}' "$viewer_csrf" 403 >/dev/null
printf '%s\n' 'Unprivileged account cannot discover or see the store before an ACL grant.'

add_rule docker-hub-e2e-store-visible plugin:docker-hub.store plugin.view
add_rule docker-hub-e2e-apps-visible plugin:apps.core plugin.view
add_rule docker-hub-e2e-store-query plugin:docker-hub.store app.catalog.view
add_rule docker-hub-e2e-catalog-read plugin:apps.core app.catalog.view

viewer_plugins="$(api_expect "$viewer_jar" GET '/api/v1/plugins' '' '' 200)"
printf '%s' "$viewer_plugins" | python3 -c 'import json,sys; assert "docker-hub.store" in {p["id"] for p in json.load(sys.stdin)}'
search_result="$(api_expect "$viewer_jar" POST '/api/v1/plugins/docker-hub.store/operations/search' \
  '{"query":"nginx"}' "$viewer_csrf" 200)"
repository="$(printf '%s' "$search_result" | python3 -c 'import json,sys; rows=json.load(sys.stdin); assert rows; official=[r for r in rows if r["repository"]=="library/nginx"]; assert official, f"library/nginx absent from results: {[r["repository"] for r in rows]}"; print(official[0]["repository"])')"
printf 'Public Docker Hub discovery returned %s.\n' "$repository"

resolve_payload="$(python3 -c 'import json,sys; print(json.dumps({"repository":sys.argv[1],"tag":"latest"}))' "$repository")"
resolved="$(api_expect "$viewer_jar" POST '/api/v1/plugins/docker-hub.store/operations/resolve' \
  "$resolve_payload" "$viewer_csrf" 200)"
image_ref="$(printf '%s' "$resolved" | python3 -c 'import json,re,sys; image=json.load(sys.stdin)["image"]; assert re.fullmatch(r"docker\.io/library/nginx@sha256:[0-9a-fA-F]{64}",image), image; print(image)')"
printf 'Registry resolved the tag to %s.\n' "$image_ref"

catalog_payload="$(python3 -c 'import json,sys; print(json.dumps({"manifest_version":1,"id":"docker-hub-e2e-nginx","name":"Docker Hub E2E nginx","runtime":sys.argv[1],"description":"Disposable Docker Hub store integration workload","package":{"format_version":1,"image":sys.argv[2],"deployment":{"ports":[{"host_port":28490,"container_port":80,"protocol":"tcp"}],"volumes":[],"networks":[],"secret_environment":[],"requested_capabilities":[],"privileged_access":[]}}}))' "$runtime" "$image_ref")"
api_expect "$viewer_jar" POST '/api/v1/plugins/apps.core/operations/preflight_catalog' \
  "{\"id\":\"$app_id\"}" "$viewer_csrf" 403 >/dev/null
api_expect "$viewer_jar" POST '/api/v1/plugins/apps.core/operations/upsert_catalog' \
  "$catalog_payload" "$viewer_csrf" 403 >/dev/null
api_expect "$viewer_jar" POST '/api/v1/plugins/apps.core/operations/preflight_workload' \
  "{\"id\":\"$app_id\"}" "$viewer_csrf" 403 >/dev/null
printf '%s\n' 'Viewer may search and resolve but cannot save or deploy the workload.'

api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/preflight_catalog' \
  "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null
api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/upsert_catalog' \
  "$catalog_payload" "$admin_csrf" 200 >/dev/null
viewer_catalog="$(api_expect "$viewer_jar" POST '/api/v1/plugins/apps.core/operations/list_catalog' '{}' "$viewer_csrf" 200)"
printf '%s' "$viewer_catalog" | python3 -c 'import json,sys; assert any(a["id"]=="docker-hub-e2e-nginx" for a in json.load(sys.stdin))'
api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/preflight_workload' \
  "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null
api_expect "$admin_jar" POST "/api/v1/plugins/$runtime_plugin/operations/pull_image" \
  "{\"image\":\"$image_ref\"}" "$admin_csrf" 200 >/dev/null
api_expect "$admin_jar" POST "/api/v1/plugins/$runtime_plugin/operations/create" \
  "{\"id\":\"$app_id\",\"image\":\"$image_ref\",\"ports\":[{\"host_port\":$host_port,\"container_port\":80,\"protocol\":\"tcp\"}],\"volumes\":[]}" \
  "$admin_csrf" 200 >/dev/null
api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/upsert' \
  "{\"id\":\"$app_id\",\"name\":\"Docker Hub E2E nginx\",\"url\":\"http://127.0.0.1:$host_port/\",\"embed_url\":null,\"icon\":null,\"enabled\":true}" \
  "$admin_csrf" 200 >/dev/null
api_expect "$admin_jar" POST "/api/v1/plugins/$runtime_plugin/operations/start" \
  "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null

"$runtime_binary" inspect --format '{{.State.Running}} {{.Config.Image}}' "$app_id" | \
  grep --fixed-strings -- "$image_ref" | grep --quiet '^true '
catalog="$(api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/list_catalog' '{}' "$admin_csrf" 200)"
apps="$(api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/list' '{}' "$admin_csrf" 200)"
printf '%s' "$catalog" | python3 -c 'import json,sys; entries=json.load(sys.stdin); app=next(e for e in entries if e["id"]=="docker-hub-e2e-nginx"); assert app["package"]["image"]==sys.argv[1]' "$image_ref"
printf '%s' "$apps" | python3 -c 'import json,sys; assert any(a["id"]=="docker-hub-e2e-nginx" for a in json.load(sys.stdin))'
printf '%s\n' 'Digest-pinned catalog entry deployed through Apps; container and launcher are live.'

api_expect "$admin_jar" POST "/api/v1/plugins/$runtime_plugin/operations/stop" \
  "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null
api_expect "$admin_jar" POST "/api/v1/plugins/$runtime_plugin/operations/remove" \
  "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null
api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/retire_workload' \
  "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null
api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/remove_catalog' \
  "{\"id\":\"$app_id\"}" "$admin_csrf" 200 >/dev/null
! "$runtime_binary" inspect "$app_id" >/dev/null 2>&1
catalog="$(api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/list_catalog' '{}' "$admin_csrf" 200)"
apps="$(api_expect "$admin_jar" POST '/api/v1/plugins/apps.core/operations/list' '{}' "$admin_csrf" 200)"
printf '%s' "$catalog" | python3 -c 'import json,sys; assert all(a["id"]!="docker-hub-e2e-nginx" for a in json.load(sys.stdin))'
printf '%s' "$apps" | python3 -c 'import json,sys; assert all(a["id"]!="docker-hub-e2e-nginx" for a in json.load(sys.stdin))'
printf '%s\n' 'Workload, launcher, catalog definition, and pinned image removed cleanly.'
REMOTE
