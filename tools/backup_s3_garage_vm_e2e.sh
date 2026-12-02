#!/usr/bin/env bash
# Real S3 interoperability against Garage inside a disposable Debian guest. All listeners are
# bound to guest loopback; no host disk or host network configuration is touched.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly local_stage=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-s3-candidate.XXXXXXXX")
daemon_binary="${HOMEKHELPER_DAEMON_BINARY:-$project_root/target/debug/homekhelperd}"
cleanup_local() {
  [[ -d $local_stage && ! -L $local_stage ]] && rm -rf -- "$local_stage"
}
trap cleanup_local EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
[[ -n "$vm_root" ]] || { echo 'HOMEKHELPER_VM_ROOT is required' >&2; exit 2; }
if [[ -n ${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-} ]]; then
  [[ -d $HOMEKHELPER_SIGNED_CANDIDATE_DIR && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || {
    printf '%s\n' 'verified candidate directory must be a real directory' >&2
    exit 2
  }
  readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
  "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
  daemon_binary="$local_stage/homekhelperd"
  tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
    -- target/debug/homekhelperd > "$daemon_binary"
  chmod 0755 "$daemon_binary"
fi
[[ -f "$daemon_binary" ]] || { echo "HomeKhelper daemon binary not found: $daemon_binary" >&2; exit 2; }
ssh_args=(-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes
  -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1)

ssh "${ssh_args[@]}" 'umask 077; cat > /tmp/homekhelper-s3-garage-e2e-daemon; chmod 0755 /tmp/homekhelper-s3-garage-e2e-daemon' < "$daemon_binary"
ssh "${ssh_args[@]}" 'bash -s' <<'REMOTE'
set -euo pipefail
readonly root="$(mktemp -d /tmp/homekhelper-s3-garage-e2e.XXXXXX)"
readonly name="hkh-s3-${root##*.}"
readonly image='dxflrs/garage@sha256:677e5b758e4425a325b811c425c026bf35a4bf42f7ddbaa773de3f4fd779a5a5'
readonly daemon='/tmp/homekhelper-s3-garage-e2e-daemon'
readonly s3_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
readonly tls_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
daemon_pid=''; nginx_pid=''; jar=''; nginx_added=false
cleanup() {
  local status=$?
  set +e
  [[ -z "$jar" ]] || rm -f -- "$jar"
  [[ -z "$daemon_pid" ]] || { kill "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null; }
  [[ -z "$nginx_pid" ]] || { kill "$nginx_pid" 2>/dev/null; wait "$nginx_pid" 2>/dev/null; }
  if (( status != 0 )); then
    [[ ! -f "$root/nginx/output.log" ]] || { echo '--- temporary Nginx output ---' >&2; cat "$root/nginx/output.log" >&2; }
    [[ ! -f "$root/nginx/error.log" ]] || { echo '--- temporary Nginx errors ---' >&2; cat "$root/nginx/error.log" >&2; }
    [[ ! -f "$root/daemon.log" ]] || { echo '--- temporary HomeKhelper daemon log ---' >&2; tail -n 80 "$root/daemon.log" >&2; }
    [[ ! -f "$root/secret-access.log" ]] || { echo '--- temporary access-key SecretStore diagnostic ---' >&2; tail -n 40 "$root/secret-access.log" >&2; }
    [[ ! -f "$root/secret-secret.log" ]] || { echo '--- temporary secret-key SecretStore diagnostic ---' >&2; tail -n 40 "$root/secret-secret.log" >&2; }
    docker logs "$name" >&2 2>/dev/null || true
  fi
  docker rm --force "$name" >/dev/null 2>&1
  if [[ "$nginx_added" == true ]]; then DEBIAN_FRONTEND=noninteractive apt-get purge --yes --quiet nginx nginx-common >/dev/null 2>&1; fi
  rm -f -- "$daemon"
  rm -rf -- "$root"
  exit "$status"
}
trap cleanup EXIT
command -v docker >/dev/null
id homekhelper >/dev/null 2>&1
docker pull "$image"
if ! dpkg-query --show --showformat='${db:Status-Status}' nginx 2>/dev/null | grep --quiet '^installed$'; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update --quiet
  apt-get install --yes --quiet nginx
  nginx_added=true
fi
install -d -m 0700 "$root/ca" "$root/meta" "$root/data" "$root/nginx" "$root/state/files/documents"
chmod 0755 "$root"

# A private CA and a DNS-SAN server cert exercise the production HTTPS path, not insecure HTTP.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 -subj '/CN=HomeKhelper S3 test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$root/ca/ca.key" -out "$root/ca/ca.crt" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -sha256 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
  -keyout "$root/ca/server.key" -out "$root/ca/server.csr" >/dev/null 2>&1
printf '%s\n' 'subjectAltName=DNS:localhost' 'keyUsage=critical,digitalSignature,keyEncipherment' \
  'extendedKeyUsage=serverAuth' > "$root/ca/server.ext"
openssl x509 -req -in "$root/ca/server.csr" -CA "$root/ca/ca.crt" -CAkey "$root/ca/ca.key" \
  -CAcreateserial -days 2 -sha256 -extfile "$root/ca/server.ext" -out "$root/ca/server.crt" >/dev/null 2>&1
chmod 0755 "$root/ca"
chmod 0644 "$root/ca/ca.crt"

rpc_secret=$(openssl rand -hex 32); admin_token=$(openssl rand -hex 32)
cat > "$root/garage.toml" <<EOF
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "0.0.0.0:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "$rpc_secret"
[s3_api]
api_bind_addr = "0.0.0.0:3900"
s3_region = "us-east-1"
[admin]
api_bind_addr = "0.0.0.0:3903"
admin_token = "$admin_token"
EOF
chmod 0600 "$root/garage.toml"
docker run --detach --name "$name" --restart=no --publish "127.0.0.1:$s3_port:3900" \
  --volume "$root/garage.toml:/etc/garage.toml:ro" --volume "$root/meta:/var/lib/garage/meta" \
  --volume "$root/data:/var/lib/garage/data" "$image" /garage server >/dev/null
node_id=''
for attempt in $(seq 1 45); do
  status=$(docker exec "$name" /garage status 2>/dev/null || true)
  node_id=$(printf '%s\n' "$status" | awk '$1 ~ /^[[:xdigit:]]+$/ && length($1) >= 16 {print $1; exit}')
  [[ -z "$node_id" ]] || break
  sleep 1
done
[[ -n "$node_id" ]] || { docker logs "$name" >&2; echo 'Garage did not become ready' >&2; exit 1; }
docker exec "$name" /garage layout assign --zone test --capacity 1G "$node_id" >/dev/null
docker exec "$name" /garage layout apply --version 1 >/dev/null
docker exec "$name" /garage bucket create hkh-backup-e2e >/dev/null
key_output=$(docker exec "$name" /garage key create hkh-backup-e2e)
access_key=$(printf '%s\n' "$key_output" | sed -n 's/^Key ID:[[:space:]]*//p' | head -n 1)
secret_key=$(printf '%s\n' "$key_output" | sed -n 's/^Secret key:[[:space:]]*//p' | head -n 1)
[[ -n "$access_key" && -n "$secret_key" ]] || { echo 'Garage key output was not recognized' >&2; exit 1; }
docker exec "$name" /garage bucket allow hkh-backup-e2e --read --write --key hkh-backup-e2e >/dev/null

cat > "$root/nginx.conf" <<EOF
pid $root/nginx/nginx.pid;
error_log $root/nginx/error.log warn;
events { worker_connections 64; }
http {
  access_log off;
  client_max_body_size 16m;
  server {
    listen 127.0.0.1:${tls_port} ssl;
    server_name localhost;
    ssl_certificate $root/ca/server.crt;
    ssl_certificate_key $root/ca/server.key;
    location / {
      proxy_http_version 1.1;
      proxy_set_header Host \$http_host;
      proxy_request_buffering off;
      proxy_buffering off;
      proxy_pass http://127.0.0.1:${s3_port};
    }
  }
}
EOF
nginx -p "$root/nginx" -c "$root/nginx.conf" -g 'daemon off;' >"$root/nginx/output.log" 2>&1 &
nginx_pid=$!
nginx -t -p "$root/nginx" -c "$root/nginx.conf"
for attempt in $(seq 1 30); do
  curl --silent --show-error --cacert "$root/ca/ca.crt" "https://localhost:$tls_port/" >/dev/null && break
  sleep 1
done
curl --silent --show-error --cacert "$root/ca/ca.crt" "https://localhost:$tls_port/" >/dev/null

printf 'real S3 integration payload\n' > "$root/state/files/documents/fixture.txt"
printf 'managed file contents\n' > "$root/state/files/documents/nested.txt"
chown -R homekhelper:homekhelper "$root/state"
printf '%s' "$access_key" | runuser -u homekhelper -- /usr/bin/homectl secret put backup.s3 garage-access \
  --state-path "$root/state/homekhelper.db" >/dev/null 2>"$root/secret-access.log"
printf '%s' "$secret_key" | runuser -u homekhelper -- /usr/bin/homectl secret put backup.s3 garage-secret \
  --state-path "$root/state/homekhelper.db" >/dev/null 2>"$root/secret-secret.log"
admin_password=$(openssl rand -base64 24 | tr -d '\n')
HOMEKHELPER_LISTEN=127.0.0.1:9081 HOMEKHELPER_STATE_PATH="$root/state/homekhelper.db" \
HOMEKHELPER_MANAGED_SHARE_ROOT="$root/state/data/shares" HOMEKHELPER_S3_CA_CERTIFICATE="$root/ca/ca.crt" \
  runuser -u homekhelper -- "$daemon" >"$root/daemon.log" 2>&1 &
daemon_pid=$!
for attempt in $(seq 1 45); do
  curl --silent --fail http://127.0.0.1:9081/api/v1/auth/status >/dev/null && break
  sleep 1
done
curl --silent --fail http://127.0.0.1:9081/api/v1/auth/status >/dev/null
jar=$(mktemp "$root/cookies.XXXXXX")
curl --fail --silent --show-error --header 'content-type: application/json' \
  --data "{\"username\":\"s3-integration-admin\",\"display_name\":\"S3 integration\",\"password\":\"$admin_password\"}" \
  http://127.0.0.1:9081/api/v1/auth/bootstrap >/dev/null
login=$(curl --fail --silent --show-error --cookie-jar "$jar" --header 'content-type: application/json' \
  --data "{\"username\":\"s3-integration-admin\",\"password\":\"$admin_password\"}" \
  http://127.0.0.1:9081/api/v1/auth/login)
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
post() {
  curl --fail-with-body --silent --show-error --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9081/api/v1/plugins/backup.s3/operations/$1"
}
post upsert "{\"id\":\"garage-e2e\",\"name\":\"Disposable Garage\",\"endpoint\":\"https://localhost:$tls_port\",\"region\":\"us-east-1\",\"bucket\":\"hkh-backup-e2e\",\"prefix\":\"homekhelper\",\"access_key_secret_key\":\"garage-access\",\"secret_key_secret_key\":\"garage-secret\",\"enabled\":true,\"max_transfer_bytes\":1048576,\"keep_versions\":1}" >/dev/null
backup=$(post run '{"id":"garage-e2e","source":"files/documents"}')
version=$(printf '%s' "$backup" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
versions=$(post versions '{"id":"garage-e2e"}')
printf '%s' "$versions" | grep --fixed-strings --quiet "$version"
post verify "{\"id\":\"garage-e2e\",\"version\":\"$version\"}" >/dev/null
post restore "{\"id\":\"garage-e2e\",\"version\":\"$version\",\"destination\":\"files/restored-from-garage\"}" >/dev/null
cmp "$root/state/files/documents/fixture.txt" "$root/state/files/restored-from-garage/fixture.txt"
cmp "$root/state/files/documents/nested.txt" "$root/state/files/restored-from-garage/nested.txt"
if post restore "{\"id\":\"garage-e2e\",\"version\":\"$version\",\"destination\":\"files/restored-from-garage\"}" >/dev/null 2>&1; then
  echo 'S3 restore unexpectedly overwrote an existing destination' >&2
  exit 1
fi
second_backup=$(post run '{"id":"garage-e2e","source":"files/documents"}')
second_version=$(printf '%s' "$second_backup" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
[[ "$version" != "$second_version" ]] || { echo 'S3 backup reused a version id' >&2; exit 1; }
retained_versions=$(post versions '{"id":"garage-e2e"}')
printf '%s' "$retained_versions" | grep --fixed-strings --quiet "$second_version"
if printf '%s' "$retained_versions" | grep --fixed-strings --quiet "$version"; then
  echo 'S3 retention kept an expired version' >&2
  exit 1
fi
post verify "{\"id\":\"garage-e2e\",\"version\":\"$second_version\"}" >/dev/null
if post verify "{\"id\":\"garage-e2e\",\"version\":\"$version\"}" >/dev/null 2>&1; then
  echo 'S3 retention left the expired backup manifest available' >&2
  exit 1
fi
printf '%s\n' 'S3 backup interoperability VM integration test passed against Garage with private-CA TLS.'
REMOTE
