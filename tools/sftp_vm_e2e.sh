#!/usr/bin/env bash
# Exercise backup.sftp through the installed daemon and a real local OpenSSH SFTP server inside a
# disposable Debian VM. The VM is the only machine modified: no host filesystem, route, mount or
# disk operation is performed. Run tools/install_vm_e2e.sh first so the installed binary contains
# the source revision being tested.
set -euo pipefail

: "${HOMEKHELPER_SFTP_VM_E2E:?set to 1 to run this disposable-VM test}"
[[ $HOMEKHELPER_SFTP_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_SFTP_VM_E2E must be 1' >&2
    exit 2
}
readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly vm_homectl="${HOMEKHELPER_SFTP_VM_HOMECTL:-/usr/bin/homectl}"
readonly run_id="${HOMEKHELPER_SFTP_VM_E2E_RUN_ID:-$$}"
[[ $run_id =~ ^[A-Za-z0-9_-]{1,40}$ ]] || {
    printf '%s\n' 'HOMEKHELPER_SFTP_VM_E2E_RUN_ID must contain only letters, digits, _ or - (max 40)' >&2
    exit 2
}
readonly local_daemon="${HOMEKHELPER_SFTP_VM_DAEMON_BINARY:-}"
readonly remote_daemon="/tmp/homekhelper-sftp-daemon-$run_id"
readonly account="hkh-sftp-e2e-$run_id"
readonly source="sftp-e2e-source-$run_id"
readonly plan="sftp-e2e-$run_id"
readonly run_root="/tmp/homekhelper-sftp-e2e-$run_id"
readonly daemon_port="${HOMEKHELPER_SFTP_VM_DAEMON_PORT:-9081}"
[[ $daemon_port =~ ^[0-9]{1,5}$ ]] && ((daemon_port >= 1 && daemon_port <= 65535)) || {
    printf '%s\n' 'HOMEKHELPER_SFTP_VM_DAEMON_PORT must be an unused TCP port' >&2
    exit 2
}

if [[ -n $local_daemon ]]; then
    [[ -x $local_daemon ]] || {
        printf '%s\n' 'HOMEKHELPER_SFTP_VM_DAEMON_BINARY must point to an executable daemon' >&2
        exit 2
    }
    nice -n 19 taskset -c 2 scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
        "$local_daemon" "root@127.0.0.1:$remote_daemon"
fi
readonly daemon_path="${local_daemon:+$remote_daemon}"

cat <<'REMOTE' | nice -n 19 taskset -c 2 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" root@127.0.0.1 \
    "export ACCOUNT=$(printf '%q' "$account") SOURCE=$(printf '%q' "$source") PLAN=$(printf '%q' "$plan") HOMECTL=$(printf '%q' "$vm_homectl") RUN_ROOT=$(printf '%q' "$run_root") DAEMON_PORT=$(printf '%q' "$daemon_port") DAEMON_PATH=$(printf '%q' "${daemon_path:-/usr/bin/homekhelperd}") RUN_ID=$(printf '%q' "$run_id"); exec nice -n 19 bash -s"
set -euo pipefail
trap 'status=$?; printf "SFTP VM E2E failed at line %s: %s (status %s)\n" "$LINENO" "$BASH_COMMAND" "$status" >&2; exit "$status"' ERR

readonly homectl="$HOMECTL"
readonly isolated_state="$RUN_ROOT/state.db"
readonly data_root="$RUN_ROOT/data"
readonly files_root="$RUN_ROOT/files"
readonly ssh_key_file="/tmp/$ACCOUNT.key"
readonly upload_root="/home/$ACCOUNT/backup"
readonly sftp_config="/etc/ssh/sshd_config.d/homekhelper-sftp-e2e-$ACCOUNT.conf"
readonly fault_wrapper="/tmp/$ACCOUNT-sftp-fault-wrapper"
readonly fault_trace="/tmp/$ACCOUNT-sftp-fault-trace"
readonly fault_marker="/run/homekhelper-sftp-e2e-$ACCOUNT.fail"
readonly reconcile_fault_marker="/home/$ACCOUNT/.homekhelper-sftp-reconcile.fail"
jar=''
failure_response=''
sshd_configured=false
daemon_pid=''
secret_created=false
fault_stage_expected=false
account_created=false
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ] && [ -f "$RUN_ROOT/daemon.log" ]; then
        printf '%s\n' 'isolated SFTP test daemon log:' >&2
        tail -n 80 "$RUN_ROOT/daemon.log" >&2 || true
    fi
    if [ -n "$daemon_pid" ]; then
        # `runuser` may fork while opening its PAM session. Killing only `$!` can
        # terminate the wrapper and leave the daemon orphaned after SSH exits.
        # Start it in a dedicated session and stop the entire process group.
        kill -TERM -- "-$daemon_pid" >/dev/null 2>&1 || kill "$daemon_pid" >/dev/null 2>&1 || true
        wait "$daemon_pid" >/dev/null 2>&1 || true
        for _ in {1..20}; do
            if ! kill -0 -- "-$daemon_pid" >/dev/null 2>&1; then
                break
            fi
            sleep 0.1
        done
        if kill -0 -- "-$daemon_pid" >/dev/null 2>&1; then
            kill -KILL -- "-$daemon_pid" >/dev/null 2>&1 || true
        fi
    fi
    rm -f -- "$ssh_key_file" "$ssh_key_file.pub"
    [ -n "$jar" ] && rm -f -- "$jar"
    [ -n "$failure_response" ] && rm -f -- "$failure_response"
    rm -f -- "$fault_wrapper" "$fault_marker" "$reconcile_fault_marker" "$fault_trace"
    if [ "$secret_created" = true ]; then
        runuser -u homekhelper -- "$homectl" secret delete backup.sftp "$PLAN.key" \
            --state-path "$isolated_state" --i-understand-this-deletes-the-secret >/dev/null 2>&1 || true
    fi
    rm -f -- "$sftp_config"
    if [ "$sshd_configured" = true ]; then
        systemctl reload ssh.service >/dev/null 2>&1 || true
    fi
    if [ "$account_created" = true ]; then
        if command -v loginctl >/dev/null 2>&1; then
            loginctl terminate-user "$ACCOUNT" >/dev/null 2>&1 || true
        fi
        for _ in {1..20}; do
            if ! ps -u "$ACCOUNT" -o pid= | grep --quiet .; then
                break
            fi
            sleep 0.1
        done
        for _ in {1..5}; do
            userdel --remove "$ACCOUNT" >/dev/null 2>&1 || true
            if ! getent passwd "$ACCOUNT" >/dev/null && [ ! -e "/home/$ACCOUNT" ]; then
                break
            fi
            sleep 0.1
        done
    fi
    if [ "$fault_stage_expected" = true ] && [ -e "/home/$ACCOUNT" ]; then
        printf 'test cleanup left the SFTP account home behind: /home/%s\n' "$ACCOUNT" >&2
        status=1
    fi
    rm -rf -- "$RUN_ROOT"
    if [ "$DAEMON_PATH" = "/tmp/homekhelper-sftp-daemon-$RUN_ID" ]; then
        rm -f -- "$DAEMON_PATH"
    fi
    return "$status"
}
trap cleanup EXIT

# Keep this test offline: it uses only the SSH server already provisioned in the disposable VM.
test -x /usr/sbin/sshd
test -x /usr/lib/openssh/sftp-server
systemctl enable --now ssh.service
# A regular nologin shell writes an error over the SSH channel and corrupts the SFTP protocol.
# Constrain the temporary account in sshd instead: ForceCommand makes it SFTP-only while keeping
# a valid shell solely so OpenSSH can start the session.
if getent passwd "$ACCOUNT" >/dev/null || [ -e "/home/$ACCOUNT" ]; then
    printf 'refusing to reuse an existing SFTP test identity: %s\n' "$ACCOUNT" >&2
    exit 1
fi
useradd --create-home --shell /bin/sh "$ACCOUNT"
account_created=true
install --directory --owner="$ACCOUNT" --group="$ACCOUNT" --mode=0700 "/home/$ACCOUNT/.ssh" "$upload_root"
ssh-keygen -q -t ed25519 -N '' -f "$ssh_key_file"
install --owner="$ACCOUNT" --group="$ACCOUNT" --mode=0600 "$ssh_key_file.pub" "/home/$ACCOUNT/.ssh/authorized_keys"
cat > "$fault_wrapper" <<'PY'
#!/usr/bin/python3
"""Pass through SFTP, or make this test account's new staging directory read-only."""
import os
import re
import struct
import subprocess
import sys

server_path, marker_path, reconcile_marker_path, upload_root, trace_path = sys.argv[1:]
if os.path.exists(reconcile_marker_path):
    print('simulated one-shot SFTP reconciliation outage', file=sys.stderr)
    sys.exit(1)
if not os.path.exists(marker_path):
    os.execv(server_path, [server_path])
with open(marker_path, 'r', encoding='ascii') as marker_file:
    fault_mode = marker_file.read().strip()
if fault_mode == 'rename-response-loss':
    with open(trace_path, 'a', encoding='ascii') as trace:
        trace.write('wrapper=started mode=rename-response-loss\n')

server = subprocess.Popen(
    [server_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, close_fds=True
)
assert server.stdin is not None and server.stdout is not None


def read_exact(stream, size):
    chunks = bytearray()
    while len(chunks) < size:
        part = stream.read(size - len(chunks))
        if not part:
            if chunks:
                raise EOFError('truncated SFTP packet')
            return None
        chunks.extend(part)
    return bytes(chunks)


def read_packet(stream):
    header = read_exact(stream, 4)
    if header is None:
        return None
    size = struct.unpack('>I', header)[0]
    if size < 1 or size > 16 * 1024 * 1024:
        raise RuntimeError('invalid SFTP packet size')
    payload = read_exact(stream, size)
    if payload is None:
        raise EOFError('missing SFTP packet payload')
    return payload


def write_packet(stream, payload):
    stream.write(struct.pack('>I', len(payload)))
    stream.write(payload)
    stream.flush()


def stage_path(packet):
    if len(packet) < 9:
        return None
    path_size = struct.unpack('>I', packet[5:9])[0]
    if len(packet) < 9 + path_size:
        return None
    path = os.fsdecode(packet[9:9 + path_size])
    prefix = upload_root.rstrip('/') + '/.homekhelper-staging-'
    if not path.startswith(prefix) or '/' in path[len(prefix):]:
        return None
    if not re.fullmatch(r'[0-9a-f-]{36}', path[len(prefix):]):
        return None
    return path


def rename_paths(packet):
    if len(packet) < 5:
        return None

    def packet_string(offset):
        if len(packet) < offset + 4:
            return None
        size = struct.unpack('>I', packet[offset:offset + 4])[0]
        start = offset + 4
        end = start + size
        if len(packet) < end:
            return None
        return packet[start:end], end

    offset = 5
    if packet[0] == 200:
        extension = packet_string(offset)
        if extension is None or extension[0] != b'posix-rename@openssh.com':
            return None
        offset = extension[1]
    elif packet[0] != 18:
        return None
    old = packet_string(offset)
    if old is None:
        return None
    new = packet_string(old[1])
    if new is None or new[1] != len(packet):
        return None
    return os.fsdecode(old[0]), os.fsdecode(new[0])


try:
    while True:
        request = read_packet(sys.stdin.buffer)
        if request is None:
            break
        write_packet(server.stdin, request)
        response = read_packet(server.stdout)
        if response is None:
            raise EOFError('SFTP server closed before replying')
        if request[0] == 14 and response[0] == 101:
            request_id = request[1:5]
            response_id = response[1:5]
            status_code = struct.unpack('>I', response[5:9])[0] if len(response) >= 9 else -1
            path = stage_path(request)
            if fault_mode == 'mkdir-response-loss' and request_id == response_id and status_code == 0 and path is not None:
                # The remote directory now exists, but the client never receives its successful
                # MKDIR acknowledgement. The durable ownership journal must let restart recovery
                # remove this exact empty stage, without guessing based on a shared prefix.
                with open(trace_path, 'a', encoding='ascii') as trace:
                    trace.write(f'injected=1 mkdir={path!r} response=success-suppressed channel=closed\n')
                server.kill()
                server.wait(timeout=10)
                os._exit(75)
            if fault_mode == 'mkdir-permission' and request_id == response_id and status_code == 0 and path is not None:
                # This process runs as the temporary SFTP account that owns the new directory.
                # The marker makes the adapter's empty-stage cleanup fail; the test trap removes
                # this isolated account home after checking the failed publication.
                marker = os.open(
                    os.path.join(path, '.e2e-permission-fault'),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o400,
                )
                os.close(marker)
                os.chmod(path, 0o500)
        if request[0] in (18, 200) and response[0] == 101:
            request_id = request[1:5]
            response_id = response[1:5]
            status_code = struct.unpack('>I', response[5:9])[0] if len(response) >= 9 else -1
            names = rename_paths(request)
            if fault_mode == 'rename-response-loss':
                with open(trace_path, 'a', encoding='ascii') as trace:
                    trace.write(
                        f'type={request[0]} request_id={request_id.hex()} '
                        f'response_id={response_id.hex()} status={status_code} names={names!r}\n'
                    )
            if fault_mode == 'rename-response-loss' and request_id == response_id and status_code == 0 and names is not None:
                old_path, new_path = names
                if old_path.startswith(upload_root.rstrip('/') + '/.homekhelper-staging-') and \
                    new_path.startswith(upload_root.rstrip('/') + '/version-'):
                    open(reconcile_marker_path, 'x', encoding='ascii').close()
                    # The server has committed the rename, but this proxy suppresses the
                    # successful STATUS packet completely and closes the SFTP channel. A
                    # nonzero ForceCommand exit makes the transport loss visible to OpenSSH.
                    with open(trace_path, 'a', encoding='ascii') as trace:
                        trace.write('injected=1 response=success-suppressed channel=closed\n')
                    server.kill()
                    server.wait(timeout=10)
                    os._exit(75)
        write_packet(sys.stdout.buffer, response)
finally:
    if not server.stdin.closed:
        server.stdin.close()
    server.wait(timeout=10)
sys.exit(server.returncode)
PY
chmod 0755 "$fault_wrapper"
printf '%s\n' \
    "Match User $ACCOUNT" \
    "  ForceCommand $fault_wrapper /usr/lib/openssh/sftp-server $fault_marker $reconcile_fault_marker $upload_root $fault_trace" \
    '  PasswordAuthentication no' \
    '  KbdInteractiveAuthentication no' \
    '  AllowTcpForwarding no' \
    '  X11Forwarding no' \
    '  PermitTTY no' > "$sftp_config"
/usr/sbin/sshd -t
systemctl reload ssh.service
sshd_configured=true

install --directory --owner=homekhelper --group=homekhelper --mode=0700 "$RUN_ROOT"
install --directory --owner=homekhelper --group=homekhelper --mode=0700 \
    "$data_root" "$files_root" "$RUN_ROOT/shares"
runuser -u homekhelper -- env \
    HOMEKHELPER_LISTEN="127.0.0.1:$DAEMON_PORT" \
    HOMEKHELPER_STATE_PATH="$isolated_state" \
    HOMEKHELPER_DEV_BOOTSTRAP_AUTH=true \
    HOMEKHELPER_MANAGED_SHARE_ROOT="$RUN_ROOT/shares" \
    "$DAEMON_PATH" >"$RUN_ROOT/daemon.log" 2>&1 &
daemon_pid=$!
readonly test_password="Sftp-e2e-$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
export PASSWORD="$test_password"

install --directory --owner=homekhelper --group=homekhelper --mode=0700 "$files_root/$SOURCE"
printf 'verified SFTP backup\n' > "$files_root/$SOURCE/payload.txt"
chown homekhelper:homekhelper "$files_root/$SOURCE/payload.txt"
fingerprint=$(ssh-keyscan -T 5 -p 22 -t ed25519 127.0.0.1 2>/dev/null \
    | ssh-keygen -lf - -E sha256 | awk 'NR == 1 { print $2 }')
[[ $fingerprint == SHA256:* ]] || { echo 'could not determine local SFTP host fingerprint' >&2; exit 1; }
runuser -u homekhelper -- "$homectl" secret put backup.sftp "$PLAN.key" \
    --state-path "$isolated_state" < "$ssh_key_file" >/dev/null
secret_created=true

for attempt in 1 2 3 4 5; do
    curl --silent --fail "http://127.0.0.1:$DAEMON_PORT/api/v1/health" >/dev/null && break
    [ "$attempt" != 5 ] || { echo 'HomeKhelper daemon did not become ready' >&2; exit 1; }
    sleep 1
done
jar=$(mktemp)
# The installer deliberately leaves local authentication uninitialized.  Bootstrap through the
# public one-time route so this test covers the same cookie and CSRF boundary as an operator, and
# remains reusable after another VM suite has already created the disposable account.
bootstrap_response=$(mktemp)
bootstrap_status=$(curl --silent --show-error --output "$bootstrap_response" --write-out '%{http_code}' \
    --header 'content-type: application/json' \
  --data "$(python3 - <<'PY'
import json, os
print(json.dumps({
    'username': 'integration-admin',
    'display_name': 'Integration Administrator',
    'password': os.environ['PASSWORD'],
}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/auth/bootstrap")
if [ "$bootstrap_status" != 201 ]; then
    printf 'bootstrap failed with HTTP %s: ' "$bootstrap_status" >&2
    cat "$bootstrap_response" >&2
    rm -f -- "$bootstrap_response"
    exit 1
fi
rm -f -- "$bootstrap_response"
login_response=$(mktemp)
login_status=$(curl --silent --show-error --cookie-jar "$jar" --output "$login_response" \
    --write-out '%{http_code}' --header 'content-type: application/json' \
    --data "$(python3 - <<'PY'
import json, os
print(json.dumps({'username': 'integration-admin', 'password': os.environ['PASSWORD']}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/auth/login")
if [ "$login_status" != 200 ]; then
    printf 'login failed with HTTP %s: ' "$login_status" >&2
    cat "$login_response" >&2
    rm -f -- "$login_response"
    exit 1
fi
login=$(cat "$login_response")
rm -f -- "$login_response"
csrf=$(printf '%s' "$login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
post() {
    local response
    if ! response=$(curl --fail-with-body --silent --show-error --cookie "$jar" \
        --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
        --data "$2" "http://127.0.0.1:$DAEMON_PORT/api/v1/plugins/$1"); then
        printf 'plugin operation %s failed: %s\n' "$1" "$response" >&2
        return 1
    fi
    printf '%s' "$response"
}
restart_daemon() {
    local signal="${1:-TERM}"
    local previous_daemon_pid="$daemon_pid"
    kill "-$signal" -- "-$daemon_pid" >/dev/null 2>&1 || \
        kill "-$signal" "$daemon_pid" >/dev/null 2>&1 || true
    wait "$daemon_pid" >/dev/null 2>&1 || true
    for _ in {1..20}; do
        if ! kill -0 -- "-$previous_daemon_pid" >/dev/null 2>&1; then
            break
        fi
        sleep 0.1
    done
    if kill -0 -- "-$previous_daemon_pid" >/dev/null 2>&1; then
        printf 'old HomeKhelper daemon process group is still alive after restart: %s\n' \
            "$previous_daemon_pid" >&2
        return 1
    fi
    daemon_pid=''
    setsid runuser -u homekhelper -- env \
        HOMEKHELPER_LISTEN="127.0.0.1:$DAEMON_PORT" \
        HOMEKHELPER_STATE_PATH="$isolated_state" \
        HOMEKHELPER_DEV_BOOTSTRAP_AUTH=true \
        HOMEKHELPER_MANAGED_SHARE_ROOT="$RUN_ROOT/shares" \
        "$DAEMON_PATH" >"$RUN_ROOT/daemon.log" 2>&1 &
    daemon_pid=$!
    if [ "$daemon_pid" = "$previous_daemon_pid" ]; then
        printf 'HomeKhelper daemon restart reused its previous process ID: %s\n' \
            "$daemon_pid" >&2
        return 1
    fi
    for attempt in {1..20}; do
        curl --silent --fail "http://127.0.0.1:$DAEMON_PORT/api/v1/health" >/dev/null && return
        sleep 0.25
    done
    printf '%s\n' 'HomeKhelper daemon did not recover after restart' >&2
    return 1
}
payload=$(python3 - "$PLAN" "$ACCOUNT" "$fingerprint" <<'PY'
import json, sys
plan, account, fingerprint = sys.argv[1:]
print(json.dumps({
  'id': plan, 'name': 'Disposable SFTP verification', 'host': '127.0.0.1', 'port': 22,
  'username': account, 'remote_path': '/home/' + account + '/backup',
  'host_fingerprint': fingerprint, 'credential_secret_key': plan + '.key', 'enabled': True,
}))
PY
)
post 'backup.sftp/operations/upsert' "$payload" >/dev/null
result=$(post 'backup.sftp/operations/run' "$(python3 - "$PLAN" "files/$SOURCE" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'source': sys.argv[2], 'max_bytes': 1048576}))
PY
)")
printf '%s' "$result" | grep --quiet '"files":1'
first_version=$(printf '%s' "$result" | python3 -c 'import json,sys; print(json.load(sys.stdin)["remote_path"])')
case "$first_version" in
    "$upload_root"/version-*) ;;
    *) printf 'unexpected published SFTP version path: %s\n' "$first_version" >&2; exit 1 ;;
esac
if [ ! -f "$first_version/payload/payload.txt" ]; then
    printf 'published SFTP tree (expected payload at version root):\n' >&2
    find "$upload_root" -mindepth 1 -maxdepth 5 -print >&2 || true
fi
test -f "$first_version/.homekhelper-manifest.json"
test "$(cat "$first_version/payload/payload.txt")" = 'verified SFTP backup'

# A subsequent run must publish a fresh immutable version and leave the first one intact.
printf 'second verified SFTP backup\n' > "$files_root/$SOURCE/payload.txt"
result=$(post 'backup.sftp/operations/run' "$(python3 - "$PLAN" "files/$SOURCE" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'source': sys.argv[2], 'max_bytes': 1048576}))
PY
)")
printf '%s' "$result" | grep --quiet '"files":1'
second_version=$(printf '%s' "$result" | python3 -c 'import json,sys; print(json.load(sys.stdin)["remote_path"])')
case "$second_version" in
    "$upload_root"/version-*) ;;
    *) printf 'unexpected published SFTP version path: %s\n' "$second_version" >&2; exit 1 ;;
esac
test "$first_version" != "$second_version"
test -f "$first_version/.homekhelper-manifest.json"
test "$(cat "$first_version/payload/payload.txt")" = 'verified SFTP backup'
test "$(cat "$second_version/payload/payload.txt")" = 'second verified SFTP backup'
test "$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d -name 'version-*' | wc -l)" -eq 2
versions=$(post 'backup.sftp/operations/versions' "$(python3 - "$PLAN" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1]}))
PY
)")
printf '%s' "$versions" | python3 -c 'import json, os, sys; versions=json.load(sys.stdin); expected={os.path.basename(path) for path in sys.argv[1:]}; assert {item["id"] for item in versions} == expected, versions; assert all(item["integrity"] == "unverified" for item in versions), versions; assert all(item["remote_path"].startswith("/home/") for item in versions), versions' "$first_version" "$second_version"
manifest=$(post 'backup.sftp/operations/verify_manifest' "$(python3 - "$PLAN" "$(basename "$second_version")" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'version_id': sys.argv[2]}))
PY
)")
printf '%s' "$manifest" | python3 -c 'import json,sys; result=json.load(sys.stdin); assert result["signature"] == "valid" and result["content_checked"] is False, result'
restore=$(post 'backup.sftp/operations/restore' "$(python3 - "$PLAN" "$(basename "$second_version")" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'version_id': sys.argv[2], 'destination': 'files/restored', 'max_bytes': 1048576}))
PY
)")
printf '%s' "$restore" | python3 -c 'import json,sys; result=json.load(sys.stdin); assert result["signature"] == "valid" and result["content_checked"] is True and result["published"] is True, result'
test "$(cat "$files_root/restored/payload.txt")" = 'second verified SFTP backup'
overwrite_response=$(mktemp)
overwrite_status=$(curl --silent --show-error --output "$overwrite_response" --write-out '%{http_code}' \
    --cookie "$jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
    --data "$(python3 - "$PLAN" "$(basename "$second_version")" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'version_id': sys.argv[2], 'destination': 'files/restored', 'max_bytes': 1048576}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/plugins/backup.sftp/operations/restore")
test "$overwrite_status" = 400
rm -f -- "$overwrite_response"
test "$(cat "$files_root/restored/payload.txt")" = 'second verified SFTP backup'
acl_response=$(mktemp)
acl_status=$(curl --silent --show-error --output "$acl_response" --write-out '%{http_code}' \
    --cookie "$jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
    --data "$(python3 - "$PLAN" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1] + '-deny', 'priority': 200, 'subject': {'user': 'integration-admin'}, 'resource': 'file:/acl-denied*', 'action': 'file.write', 'effect': 'deny'}))
PY
)" \
    "http://127.0.0.1:$DAEMON_PORT/api/v1/policy/rules")
if [ "$acl_status" != 200 ]; then
    printf 'could not install scoped restore ACL: HTTP %s: ' "$acl_status" >&2
    cat "$acl_response" >&2
    exit 1
fi
rm -f -- "$acl_response"
acl_response=$(mktemp)
acl_status=$(curl --silent --show-error --output "$acl_response" --write-out '%{http_code}' \
    --cookie "$jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
    --data "$(python3 - "$PLAN" "$(basename "$second_version")" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'version_id': sys.argv[2], 'destination': 'files/acl-denied', 'max_bytes': 1048576}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/plugins/backup.sftp/operations/restore")
if [ "$acl_status" = 200 ]; then
    printf '%s\n' 'SFTP restore ignored a file.write deny rule' >&2
    exit 1
fi
rm -f -- "$acl_response"
test ! -e "$files_root/acl-denied"
test -z "$(find "$files_root" -mindepth 1 -maxdepth 1 -type d -name '.homekhelper-sftp-restore-*' -print -quit)"
printf 'tampered remote payload\n' > "$second_version/payload/payload.txt"
corrupt_response=$(mktemp)
corrupt_status=$(curl --silent --show-error --output "$corrupt_response" --write-out '%{http_code}' \
    --cookie "$jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
    --data "$(python3 - "$PLAN" "$(basename "$second_version")" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'version_id': sys.argv[2], 'destination': 'files/corrupt-restore', 'max_bytes': 1048576}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/plugins/backup.sftp/operations/restore")
test "$corrupt_status" = 400
rm -f -- "$corrupt_response"
test ! -e "$files_root/corrupt-restore"
test "$(cat "$files_root/restored/payload.txt")" = 'second verified SFTP backup'
test -z "$(find "$files_root" -mindepth 1 -maxdepth 1 -type d -name '.homekhelper-sftp-restore-*' -print -quit)"
if find "$upload_root" -mindepth 1 -maxdepth 1 -type d -name '.homekhelper-staging-*' -print -quit | grep --quiet .; then
    printf '%s\n' 'successful SFTP publication left an unexpected staging directory' >&2
    exit 1
fi
first_digest=$(sha256sum "$first_version/payload/payload.txt" | awk '{print $1}')
second_digest=$(sha256sum "$second_version/payload/payload.txt" | awk '{print $1}')

# The test-only ForceCommand wrapper waits for this transfer's MKDIR response, writes an
# unowned marker into that exact stage, and removes the account's write bit before acknowledging
# MKDIR. Recovery must retain the record while the unowned marker blocks final rmdir.
printf 'third transfer must not publish\n' > "$files_root/$SOURCE/payload.txt"
chown homekhelper:homekhelper "$files_root/$SOURCE/payload.txt"
printf 'mkdir-permission\n' > "$fault_marker"
chmod 0644 "$fault_marker"
fault_stage_expected=true
failure_response=$(mktemp)
failure_status=$(curl --silent --show-error --max-time 45 --output "$failure_response" \
    --write-out '%{http_code}' --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' \
    --data "$(python3 - "$PLAN" "files/$SOURCE" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'source': sys.argv[2], 'max_bytes': 1048576}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/plugins/backup.sftp/operations/run")
rm -f -- "$fault_marker"
if [ "$failure_status" != 400 ]; then
    printf 'permission-injected SFTP transfer returned HTTP %s: ' "$failure_status" >&2
    cat "$failure_response" >&2
    exit 1
fi
failure_body=$(cat "$failure_response")
rm -f -- "$failure_response"
failure_response=''

stage_path=''
for attempt in {1..20}; do
    stage_path=$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d \
        -name '.homekhelper-staging-*' -print -quit)
    [ -n "$stage_path" ] && break
    sleep 0.1
done
test -n "$stage_path" || {
    printf '%s\n' 'permission fault did not leave the expected isolated staging directory' >&2
    printf 'injected transfer error response: %s\n' "$failure_body" >&2
    printf 'SFTP remote tree after injected failure:\n' >&2
    find "$upload_root" -mindepth 1 -maxdepth 5 -printf '%M %p\n' >&2 || true
    exit 1
}
test "$(stat -c '%a' "$stage_path")" = 500
test -f "$stage_path/.e2e-permission-fault"
test "$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d -name 'version-*' | wc -l)" -eq 2
test "$(sha256sum "$first_version/payload/payload.txt" | awk '{print $1}')" = "$first_digest"
test "$(sha256sum "$second_version/payload/payload.txt" | awk '{print $1}')" = "$second_digest"

status=$(post 'backup.sftp/operations/staging_status' "$(python3 - "$PLAN" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1]}))
PY
)")
printf '%s' "$status" | python3 -c 'import json,sys; rows=json.load(sys.stdin); assert len(rows)==1 and rows[0]["status"]=="recovery_pending", rows; assert "remote_path" not in rows[0] and "stage_uuid" not in rows[0], rows'
pending_version=$(printf '%s' "$status" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["version_id"])')
wrong_recovery=$(mktemp)
wrong_status=$(curl --silent --show-error --output "$wrong_recovery" --write-out '%{http_code}' \
    --cookie "$jar" --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
    --data "$(python3 - "$PLAN" "$pending_version" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'version_id': sys.argv[2], 'confirmation': 'wrong'}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/plugins/backup.sftp/operations/recover_staging")
test "$wrong_status" = 400
rm -f -- "$wrong_recovery"
test -d "$stage_path"

# Simulate restored write access after a daemon restart. The marker is outside HomeKhelper's
# ownership journal, so it must not be removed by recovery.
chmod 0700 "$stage_path"
rm -f -- "$stage_path/.e2e-permission-fault"
restart_daemon
post 'backup.sftp/operations/recover_staging' "$(python3 - "$PLAN" "$pending_version" <<'PY'
import json, sys
version = sys.argv[2]
print(json.dumps({'id': sys.argv[1], 'version_id': version,
                  'confirmation': 'recover-sftp-staging:' + version}))
PY
)" >/dev/null
test ! -e "$stage_path"
test "$(post 'backup.sftp/operations/staging_status' "$(python3 - "$PLAN" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1]}))
PY
)")" = '[]'
fault_stage_expected=false

# Suppress the successful STATUS response to the final atomic rename after the OpenSSH server has
# committed it. The proxy verifies the matching request/response IDs and stage-to-version paths,
# then closes the SFTP channel without forwarding that response. The immediate read-after-write
# check fails once. After daemon restart, the durable journal must validate the
# signed immutable version and return that report without creating a duplicate version.
foreign_archive="$upload_root/unrelated-archive"
foreign_stage="$upload_root/.homekhelper-staging-a0000000-0000-4000-8000-000000000001"
install --directory --owner="$ACCOUNT" --group="$ACCOUNT" --mode=0700 \
    "$foreign_archive" "$foreign_stage"
printf 'pre-existing published data must survive recovery\n' > "$foreign_archive/sentinel.txt"
printf 'pre-existing foreign staging data must survive recovery\n' > "$foreign_stage/sentinel.txt"
chown "$ACCOUNT:$ACCOUNT" "$foreign_archive/sentinel.txt" "$foreign_stage/sentinel.txt"
rm -f -- "$fault_trace"
printf 'rename-response-loss\n' > "$fault_marker"
failure_response=$(mktemp)
failure_status=$(curl --silent --show-error --max-time 45 --output "$failure_response" \
    --write-out '%{http_code}' --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' \
    --data "$(python3 - "$PLAN" "files/$SOURCE" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'source': sys.argv[2], 'max_bytes': 1048576}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/plugins/backup.sftp/operations/run")
if ! grep --quiet '^injected=1 response=success-suppressed channel=closed$' "$fault_trace"; then
    printf 'rename acknowledgement-loss injector did not fire (HTTP %s; marker=%s)\n' \
        "$failure_status" "$([ -e "$fault_marker" ] && printf present || printf absent)" >&2
    printf 'transfer response: ' >&2
    cat "$failure_response" >&2
    if [ -f "$fault_trace" ]; then cat "$fault_trace" >&2; fi
    exit 1
fi
rm -f -- "$fault_marker"
if [ "$failure_status" != 400 ]; then
    printf 'rename-response-loss transfer returned HTTP %s: ' "$failure_status" >&2
    cat "$failure_response" >&2
    if [ -f "$fault_trace" ]; then cat "$fault_trace" >&2; fi
    exit 1
fi
failure_body=$(cat "$failure_response")
rm -f -- "$failure_response"
failure_response=''
rm -f -- "$fault_marker"
test -f "$reconcile_fault_marker"
test "$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d -name 'version-*' | wc -l)" -eq 3
status=$(post 'backup.sftp/operations/staging_status' "$(python3 - "$PLAN" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1]}))
PY
)")
printf '%s' "$status" | python3 -c 'import json,sys; rows=json.load(sys.stdin); assert len(rows)==1, rows'
published_version=$(printf '%s' "$status" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["version_id"])')
published_path="$upload_root/$published_version"
test -f "$published_path/.homekhelper-manifest.json"
rm -f -- "$reconcile_fault_marker"
restart_daemon KILL
recovered=$(post 'backup.sftp/operations/run' "$(python3 - "$PLAN" "files/$SOURCE" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'source': sys.argv[2], 'max_bytes': 1048576}))
PY
)")
test "$(printf '%s' "$recovered" | python3 -c 'import json,sys; print(json.load(sys.stdin)["remote_path"])')" = "$published_path"
test "$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d -name 'version-*' | wc -l)" -eq 3
test "$(post 'backup.sftp/operations/staging_status' "$(python3 - "$PLAN" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1]}))
PY
)")" = '[]'
test "$(cat "$published_path/payload/payload.txt")" = 'third transfer must not publish'
test "$(cat "$foreign_archive/sentinel.txt")" = 'pre-existing published data must survive recovery'
test "$(cat "$foreign_stage/sentinel.txt")" = 'pre-existing foreign staging data must survive recovery'
unexpected_stage=$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d \
    -name '.homekhelper-staging-*' ! -path "$foreign_stage" -print -quit)
if [ -n "$unexpected_stage" ]; then
    printf 'SFTP restart recovery left a known staging directory behind: %s\n' \
        "$unexpected_stage" >&2
    exit 1
fi

# Lose the successful response to a real MKDIR before any payload transfer starts. Recovery on
# the next daemon start must clean the exact UUID-owned empty stage and leave an unrelated stage
# with a sentinel untouched. The retry then publishes one new immutable version.
printf 'fourth transfer must recover after mkdir\n' > "$files_root/$SOURCE/payload.txt"
chown homekhelper:homekhelper "$files_root/$SOURCE/payload.txt"
rm -f -- "$fault_trace"
printf 'mkdir-response-loss\n' > "$fault_marker"
failure_response=$(mktemp)
failure_status=$(curl --silent --show-error --max-time 45 --output "$failure_response" \
    --write-out '%{http_code}' --cookie "$jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' \
    --data "$(python3 - "$PLAN" "files/$SOURCE" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'source': sys.argv[2], 'max_bytes': 1048576}))
PY
)" "http://127.0.0.1:$DAEMON_PORT/api/v1/plugins/backup.sftp/operations/run")
if ! grep --quiet '^injected=1 mkdir=.*response=success-suppressed channel=closed$' "$fault_trace"; then
    printf 'mkdir acknowledgement-loss injector did not fire (HTTP %s)\n' \
        "$failure_status" >&2
    cat "$failure_response" >&2
    cat "$fault_trace" >&2
    exit 1
fi
rm -f -- "$fault_marker"
if [ "$failure_status" != 400 ]; then
    printf 'mkdir-response-loss transfer returned HTTP %s: ' "$failure_status" >&2
    cat "$failure_response" >&2
    exit 1
fi
failure_body=$(cat "$failure_response")
rm -f -- "$failure_response"
failure_response=''
test "$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d -name 'version-*' | wc -l)" -eq 3
status=$(post 'backup.sftp/operations/staging_status' "$(python3 - "$PLAN" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1]}))
PY
)")
printf '%s' "$status" | python3 -c 'import json,sys; rows=json.load(sys.stdin); assert len(rows)==1 and rows[0]["status"]=="recovery_pending", rows'
mkdir_pending_version=$(printf '%s' "$status" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["version_id"])')
mkdir_stage_uuid=$(python3 - "$mkdir_pending_version" <<'PY'
import sys
version = sys.argv[1]
parts = version.split('-', 2)
assert len(parts) == 3 and parts[0] == 'version' and parts[1].isdigit(), version
print(parts[2])
PY
)
mkdir_stage_path="$upload_root/.homekhelper-staging-$mkdir_stage_uuid"
test -d "$mkdir_stage_path"
test -z "$(find "$mkdir_stage_path" -mindepth 1 -print -quit)"
test ! -e "$upload_root/$mkdir_pending_version"
unowned_stage="$upload_root/.homekhelper-staging-f0000000-0000-4000-8000-000000000001"
install --directory --owner="$ACCOUNT" --group="$ACCOUNT" --mode=0700 "$unowned_stage"
printf 'must remain untouched by recovery\n' > "$unowned_stage/sentinel.txt"
chown "$ACCOUNT:$ACCOUNT" "$unowned_stage/sentinel.txt"

# Recovery removes the journal-owned empty stage, proceeds with a fresh upload, and leaves the
# deliberately unowned sibling unchanged. This catches prefix-based cleanup that could erase a
# different transfer's directory.
restart_daemon KILL
recovered=$(post 'backup.sftp/operations/run' "$(python3 - "$PLAN" "files/$SOURCE" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1], 'source': sys.argv[2], 'max_bytes': 1048576}))
PY
)")
mkdir_retry_path=$(printf '%s' "$recovered" | python3 -c 'import json,sys; print(json.load(sys.stdin)["remote_path"])')
mkdir_retry_version=${mkdir_retry_path##*/}
test "$mkdir_retry_version" != "$mkdir_pending_version"
test ! -e "$mkdir_stage_path"
test -d "$unowned_stage"
test "$(cat "$unowned_stage/sentinel.txt")" = 'must remain untouched by recovery'
test "$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d -name '.homekhelper-staging-*' | wc -l)" -eq 2
test "$(cat "$foreign_stage/sentinel.txt")" = 'pre-existing foreign staging data must survive recovery'
test "$(find "$upload_root" -mindepth 1 -maxdepth 1 -type d -name 'version-*' | wc -l)" -eq 4
test "$(cat "$mkdir_retry_path/payload/payload.txt")" = 'fourth transfer must recover after mkdir'
test "$(post 'backup.sftp/operations/staging_status' "$(python3 - "$PLAN" <<'PY'
import json, sys
print(json.dumps({'id': sys.argv[1]}))
PY
)")" = '[]'
rm -rf -- "$unowned_stage"

post 'backup.sftp/operations/remove' "$(python3 - "$PLAN" <<'PY'
import json,sys
print(json.dumps({'id':sys.argv[1]}))
PY
)" >/dev/null
REMOTE

printf '%s\n' 'SFTP VM publication, mkdir/rename-response-loss recovery after daemon restart, and permission-failure tests passed.'
