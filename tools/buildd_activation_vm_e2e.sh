#!/usr/bin/env bash
# Exercise the installed Debian buildd systemd template through successful activation and
# automatic rollback against the real /var/lib/homekhelper Btrfs subvolume. No partitions are touched.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_BUILDD_ACTIVATION_VM_E2E:?set to 1 to run the disposable VM acceptance test}"
[[ $HOMEKHELPER_RUN_BUILDD_ACTIVATION_VM_E2E == 1 ]] || exit 2
: "${HOMEKHELPER_SIGNED_CANDIDATE_DIR:?set the signed candidate directory installed in the VM}"
: "${HOMEKHELPER_VM_ROOT:?set the disposable Debian VM root}"

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
readonly vm_root=$(cd -- "$HOMEKHELPER_VM_ROOT" && pwd -P)
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-$vm_root/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@$ssh_host}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-$vm_root/known_hosts}"
readonly run_id=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
readonly local_root=$(mktemp -d "${TMPDIR:-/var/tmp}/homekhelper-buildd-activation-$run_id.XXXXXX")
readonly remote_root="/var/tmp/homekhelper-buildd-activation-$run_id"

cleanup_host() {
    rm -rf -- "$local_root"
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
        "rm -rf -- '$remote_root'" >/dev/null 2>&1 || true
}
trap cleanup_host EXIT

[[ $ssh_host == 127.0.0.1 && $ssh_target == root@127.0.0.1 ]] || {
    printf '%s\n' 'This fixture permits only root SSH through the disposable VM loopback forward.' >&2
    exit 2
}
[[ -r $ssh_key && -r $ssh_known_hosts ]] || {
    printf '%s\n' 'Disposable VM SSH key and pinned known-hosts file are required.' >&2
    exit 2
}
[[ -d $candidate_directory && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || exit 2
"$source_root/tools/candidate_artifact.sh" verify "$candidate_directory"

readonly candidate_tar="$candidate_directory/candidate-artifact.tar"
tar --extract --file "$candidate_tar" --directory "$local_root" --no-same-owner \
    --no-same-permissions -- target/debug/corec target/debug/homekhelperd \
    target/release/homekhelperd web \
    packaging/systemd/homekhelper-buildd@.service
readonly unit_source="$local_root/packaging/systemd/homekhelper-buildd@.service"
grep -Fxq 'ReadWritePaths=/var/lib' "$unit_source" || {
    printf '%s\n' 'Candidate buildd unit does not contain the Btrfs rollback write parent.' >&2
    exit 2
}

sha_for_candidate_path() {
    tar --extract --to-stdout --file "$candidate_tar" -- "$1" | sha256sum | cut -d ' ' -f 1
}
{
    printf '%s  %s\n' "$(sha_for_candidate_path target/debug/corec)" /usr/bin/corec
    printf '%s  %s\n' "$(sha_for_candidate_path target/debug/homekhelper-buildd)" /usr/bin/homekhelper-buildd
    printf '%s  %s\n' "$(sha_for_candidate_path target/debug/homekhelper-generation-resolver)" /usr/bin/homekhelper-generation-resolver
    printf '%s  %s\n' "$(sha_for_candidate_path packaging/systemd/homekhelper-buildd@.service)" /etc/systemd/system/homekhelper-buildd@.service
} > "$local_root/installed-inputs.sha256"
sha_for_candidate_path target/debug/homekhelperd > "$local_root/candidate-daemon.sha256"

openssl rand -out "$local_root/signing.key" 32
cat > "$local_root/healthy-migration.json" <<EOF
{"format_version":1,"id":"buildd-activation-$run_id-healthy","operations":[{"op":"set_if_absent","namespace":"buildd-activation-e2e","key":"healthy-$run_id","value":"committed"}]}
EOF
cat > "$local_root/rollback-migration.json" <<EOF
{"format_version":1,"id":"buildd-activation-$run_id-rollback","operations":[{"op":"set_if_absent","namespace":"buildd-activation-e2e","key":"rollback-$run_id","value":"must-not-survive"}]}
EOF
(
    cd -- "$local_root"
    ./target/debug/corec build --output base --daemon ./target/release/homekhelperd \
        --signing-key signing.key >/dev/null
    ./target/debug/corec build --output healthy --daemon ./target/release/homekhelperd \
        --signing-key signing.key --migration healthy-migration.json >/dev/null
    ./target/debug/corec build --output rollback --daemon ./target/release/homekhelperd \
        --signing-key signing.key --migration rollback-migration.json >/dev/null
)
python3 - "$local_root/base/generation.json" "$local_root/trusted-generation-public-key" <<'PY'
import json
import pathlib
import sys
manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
pathlib.Path(sys.argv[2]).write_text(manifest["signing_public_key"] + "\n")
PY
tar --create --file "$local_root/generations.tar" --directory "$local_root" \
    base healthy rollback trusted-generation-public-key installed-inputs.sha256 candidate-daemon.sha256

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "install --directory --owner root --group root --mode 0700 '$remote_root'"
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$local_root/generations.tar" "$ssh_target:$remote_root/generations.tar"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$remote_root' '$run_id'" <<'REMOTE'
set -Eeuo pipefail
readonly transfer_root=$1
readonly token=$2
readonly state_root=/var/lib/homekhelper
readonly production_generation_root=/var/lib/homekhelper-generations
readonly generation_root="$production_generation_root/buildd-activation-$token"
readonly snapshot_root="/var/lib/homekhelper-snapshots/buildd-activation-$token"
readonly backup_snapshot="$snapshot_root/original-state"
readonly restore_staging="/var/lib/.homekhelper-restore-buildd-$token"
readonly restore_previous="/var/lib/.homekhelper-previous-buildd-$token"
readonly start_guard="$generation_root/allow-start"
readonly inbox=/var/lib/homekhelper/build-inbox
readonly results=/var/lib/homekhelper-build-results
readonly daemon_dropin_directory=/etc/systemd/system/homekhelperd.service.d
readonly daemon_dropin="$daemon_dropin_directory/90-homekhelper-buildd-activation-$token.conf"
readonly buildd_dropin_directory=/etc/systemd/system/homekhelper-buildd@.service.d
readonly buildd_dropin="$buildd_dropin_directory/90-homekhelper-buildd-activation-$token.conf"
base_id=''
healthy_id=''
rollback_id=''
healthy_job=''
rollback_job=''
backup_created=false
overrides_installed=false
cleanup_failed=false

wait_health() {
  local attempt
  for attempt in $(seq 1 30); do
    curl --fail --silent --max-time 2 http://127.0.0.1:9080/api/v1/health >/dev/null && return 0
    sleep 1
  done
  return 1
}

restore_original_state() {
  local owner group mode
  [[ -d $state_root && ! -L $state_root ]] || return 1
  [[ ! -e $restore_staging && ! -L $restore_staging \
    && ! -e $restore_previous && ! -L $restore_previous ]] || return 1
  owner=$(stat -c '%u' "$state_root")
  group=$(stat -c '%g' "$state_root")
  mode=$(stat -c '%a' "$state_root")
  btrfs subvolume snapshot "$backup_snapshot" "$restore_staging" >/dev/null || return 1
  chown "$owner:$group" "$restore_staging" || return 1
  chmod "$mode" "$restore_staging" || return 1
  mv -- "$state_root" "$restore_previous" || return 1
  if ! mv -- "$restore_staging" "$state_root"; then
    mv -- "$restore_previous" "$state_root" || return 1
    return 1
  fi
  btrfs subvolume delete "$restore_previous" >/dev/null || return 1
  sync -f /var/lib || return 1
  return 0
}

cleanup() {
  status=$?
  set +e
  for job in "$healthy_job" "$rollback_job"; do
    [[ $job =~ ^[0-9a-f-]{36}$ ]] || continue
    systemctl stop "homekhelper-buildd@$job.service" >/dev/null 2>&1
    rm -rf -- "$inbox/$job"
    rm -f -- "$inbox/$job.json" "$results/$job.json"
  done
  if [[ $backup_created == true ]]; then
    systemctl stop homekhelperd.service >/dev/null 2>&1 || cleanup_failed=true
  fi
  if [[ $overrides_installed == true ]]; then
    rm -f -- "$daemon_dropin" "$buildd_dropin"
    systemctl daemon-reload >/dev/null 2>&1 || cleanup_failed=true
  fi
  if [[ $backup_created == true && $cleanup_failed == false ]]; then
    restore_original_state || cleanup_failed=true
  fi
  if [[ $overrides_installed == true || $backup_created == true ]]; then
    systemctl start homekhelperd.service >/dev/null 2>&1 || cleanup_failed=true
    wait_health || cleanup_failed=true
  fi
  if [[ $cleanup_failed == false ]]; then
    if [[ -d $generation_root && ! -L $generation_root ]]; then rm -rf -- "$generation_root"; fi
    if [[ -d $snapshot_root && ! -L $snapshot_root ]]; then
      while IFS= read -r -d '' snapshot; do
        [[ -d $snapshot && ! -L $snapshot ]] || { cleanup_failed=true; break; }
        btrfs subvolume show "$snapshot" >/dev/null 2>&1 \
          && btrfs subvolume delete "$snapshot" >/dev/null 2>&1 || cleanup_failed=true
      done < <(find "$snapshot_root" -mindepth 1 -maxdepth 1 -print0)
      [[ $cleanup_failed == true ]] || rmdir -- "$snapshot_root" || cleanup_failed=true
    fi
  fi
  if [[ $cleanup_failed == true ]]; then
    printf 'Cleanup failed. Preserve the original state snapshot at %s and inspect systemd.\n' \
      "$backup_snapshot" >&2
    rm -rf -- "$transfer_root"
    exit 1
  fi
  rm -rf -- "$transfer_root"
  exit "$status"
}
trap cleanup EXIT

[[ $(findmnt -no FSTYPE /var/lib) == btrfs ]] || {
  printf '%s\n' '/var/lib is not Btrfs; refusing the activation test.' >&2; exit 2;
}
for path in "$state_root" "$production_generation_root" "$inbox" "$results" \
    /var/lib/homekhelper-snapshots; do
  [[ -d $path && ! -L $path ]] || { printf 'Required installed path is missing or unsafe: %s\n' "$path" >&2; exit 2; }
done
btrfs subvolume show "$state_root" >/dev/null 2>&1 || {
  printf '%s\n' '/var/lib/homekhelper is not a Btrfs subvolume.' >&2; exit 2;
}
[[ ! -e $generation_root && ! -L $generation_root \
  && ! -e $snapshot_root && ! -L $snapshot_root \
  && ! -e $restore_staging && ! -L $restore_staging \
  && ! -e $restore_previous && ! -L $restore_previous ]] || {
  printf '%s\n' 'Refusing to replace a pre-existing buildd activation test path.' >&2; exit 2;
}
[[ ! -e $daemon_dropin && ! -L $daemon_dropin && ! -e $buildd_dropin && ! -L $buildd_dropin ]] || {
  printf '%s\n' 'Refusing to replace a pre-existing systemd drop-in.' >&2; exit 2;
}
[[ $(systemctl is-active homekhelperd.service) == active ]] || {
  printf '%s\n' 'HomeKhelper must be active before the test.' >&2; exit 2;
}
wait_health || { printf '%s\n' 'HomeKhelper must be healthy before the test.' >&2; exit 2; }
if systemctl list-units --state=active --plain --no-legend 'homekhelper-buildd@*.service' | grep -q .; then
  printf '%s\n' 'Another generation deployment is active; refusing to overlap it.' >&2; exit 2
fi
if command -v podman >/dev/null && [[ -n $(podman ps --quiet) ]]; then
  printf '%s\n' 'Podman workloads are running; refusing to restart HomeKhelper during their test.' >&2; exit 2
fi
if command -v docker >/dev/null && [[ -n $(docker ps --quiet 2>/dev/null || true) ]]; then
  printf '%s\n' 'Docker workloads are running; refusing to restart HomeKhelper during their test.' >&2; exit 2
fi

(cd "$transfer_root" && tar --extract --file generations.tar --no-same-owner --no-same-permissions)
(cd "$transfer_root" && sha256sum --check installed-inputs.sha256)
sha256sum --check --status <(printf '%s  %s\n' \
  "$(cat "$transfer_root/candidate-daemon.sha256")" /usr/bin/homekhelperd) || {
  printf '%s\n' 'Installed daemon does not match target/debug/homekhelperd in the signed candidate.' >&2; exit 2;
}
daemon_pid=$(systemctl show homekhelperd.service -p MainPID --value)
[[ $daemon_pid =~ ^[1-9][0-9]*$ && $(readlink -f "/proc/$daemon_pid/exe") == /usr/bin/homekhelperd ]] || {
  printf '%s\n' 'Running daemon is not the packaged target/debug daemon.' >&2; exit 2;
}
base_id=$(python3 - "$transfer_root/base/generation.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding='utf-8'))['id'])
PY
)
healthy_id=$(python3 - "$transfer_root/healthy/generation.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding='utf-8'))['id'])
PY
)
rollback_id=$(python3 - "$transfer_root/rollback/generation.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding='utf-8'))['id'])
PY
)
healthy_job=$(python3 -c 'import uuid; print(uuid.uuid4())')
rollback_job=$(python3 -c 'import uuid; print(uuid.uuid4())')
[[ $base_id =~ ^[0-9a-f-]{36}$ && $healthy_id =~ ^[0-9a-f-]{36}$ && $rollback_id =~ ^[0-9a-f-]{36}$ \
  && $base_id != "$healthy_id" && $healthy_id != "$rollback_id" && $healthy_job != "$rollback_job" ]] || exit 2

[[ $(systemctl is-active homekhelperd.service) == active ]] || exit 2
[[ ! -e $inbox/$healthy_job && ! -L $inbox/$healthy_job \
  && ! -e $inbox/$healthy_job.json && ! -L $inbox/$healthy_job.json \
  && ! -e $inbox/$rollback_job && ! -L $inbox/$rollback_job \
  && ! -e $inbox/$rollback_job.json && ! -L $inbox/$rollback_job.json \
  && ! -e $results/$healthy_job.json && ! -L $results/$healthy_job.json \
  && ! -e $results/$rollback_job.json && ! -L $results/$rollback_job.json ]] || exit 2
[[ $(systemctl show "homekhelper-buildd@$healthy_job.service" -p ProtectSystem --value) == strict ]] || {
  printf '%s\n' 'Installed buildd template does not keep ProtectSystem=strict.' >&2; exit 2;
}
[[ $(systemctl show "homekhelper-buildd@$healthy_job.service" -p ReadWritePaths --value) == /var/lib ]] || {
  printf '%s\n' 'Installed buildd template does not allow the atomic Btrfs rollback parent.' >&2; exit 2;
}
[[ $(stat -c '%u' /var/lib/homekhelper-snapshots) == 0 ]] || {
  printf '%s\n' 'Snapshot root is not owned by root.' >&2; exit 2;
}
snapshot_mode=$(stat -c '%a' /var/lib/homekhelper-snapshots)
(( (8#$snapshot_mode & 0022) == 0 )) || {
  printf '%s\n' 'Snapshot root is writable by group or others.' >&2; exit 2;
}

install --directory --owner root --group root --mode 0755 "$generation_root"
cat > "$start_guard" <<EOF
#!/bin/sh
exec /usr/bin/grep --fixed-strings --line-regexp --quiet --invert-match '$rollback_id' '$generation_root/current'
EOF
chmod 0755 "$start_guard"
install --directory --owner root --group root --mode 0700 "$snapshot_root"
btrfs subvolume snapshot -r "$state_root" "$backup_snapshot" >/dev/null
backup_created=true

install --directory --owner root --group root --mode 0755 "$daemon_dropin_directory" "$buildd_dropin_directory"
overrides_installed=true
cat > "$daemon_dropin" <<EOF
[Service]
ExecStartPre=
ExecStartPre=+/usr/bin/corec recover-systemd-activation --root $generation_root --state-subvolume $state_root --managed-parent /var/lib --snapshot-dir homekhelper-snapshots/buildd-activation-$token
ExecStartPre=+/usr/bin/homekhelper-generation-resolver --generation-root $generation_root
ExecStartPre=+$start_guard
ExecStart=
ExecStart=/usr/bin/homekhelper-generation-resolver --generation-root $generation_root --execute
EOF
cat > "$buildd_dropin" <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/homekhelper-buildd %i --inbox $inbox --generation-root $generation_root --trusted-public-key $generation_root/trusted-generation-public-key --state-subvolume $state_root --result-directory $results --managed-parent /var/lib --snapshot-dir homekhelper-snapshots/buildd-activation-$token
EOF
systemd-analyze verify /etc/systemd/system/homekhelperd.service \
  /etc/systemd/system/homekhelper-buildd@.service
systemctl daemon-reload
[[ $(systemctl show "homekhelper-buildd@$healthy_job.service" -p ProtectSystem --value) == strict ]]
[[ $(systemctl show "homekhelper-buildd@$healthy_job.service" -p ReadWritePaths --value) == /var/lib ]]

install --directory --owner root --group root --mode 0755 "$generation_root"
/usr/bin/corec install "$transfer_root/base" --root "$generation_root" \
  --trusted-public-key "$transfer_root/trusted-generation-public-key" >/dev/null
/usr/bin/corec install "$transfer_root/healthy" --root "$generation_root" \
  --trusted-public-key "$transfer_root/trusted-generation-public-key" >/dev/null
HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH=1 /usr/bin/corec activate "$base_id" \
  --root "$generation_root" --unsafe-pointer-switch >/dev/null
systemctl restart homekhelperd.service
wait_health

submit_and_wait() {
  local job_id=$1 generation=$2 expected=$3 result state
  install --directory --owner root --group root --mode 0700 "$inbox/$job_id"
  install --directory --owner root --group root --mode 0700 "$inbox/$job_id/generation"
  cp -a -- "$generation/." "$inbox/$job_id/generation/"
  python3 - "$inbox/$job_id.json" "$job_id" "$generation/generation.json" <<'PY'
import json, pathlib, sys
manifest = json.loads(pathlib.Path(sys.argv[3]).read_text())
pathlib.Path(sys.argv[1]).write_text(json.dumps({
    "format_version": 1,
    "activate": True,
    "generation_id": manifest["id"],
    "state": "staged",
}))
PY
  chmod 0600 "$inbox/$job_id.json"
  systemctl start --no-block "homekhelper-buildd@$job_id.service"
  for _ in $(seq 1 120); do
    if [[ -f $results/$job_id.json && ! -L $results/$job_id.json ]]; then
      result=$(cat "$results/$job_id.json")
      state=$(RESULT="$result" python3 -c 'import json,os; print(json.loads(os.environ["RESULT"]).get("state", ""))')
      [[ $state == "$expected" ]] && return 0
      [[ $state == completed || $state == failed ]] && {
        printf 'buildd job %s ended in %s, expected %s: %s\n' "$job_id" "$state" "$expected" "$result" >&2
        journalctl -u "homekhelper-buildd@$job_id.service" --no-pager -n 40 >&2 || true
        return 1
      }
    fi
    sleep 1
  done
  journalctl -u "homekhelper-buildd@$job_id.service" --no-pager -n 60 >&2 || true
  printf 'buildd job %s did not complete within 120 seconds\n' "$job_id" >&2
  return 1
}

submit_and_wait "$healthy_job" "$transfer_root/healthy" completed
[[ $(cat "$generation_root/current") == "$healthy_id" ]]
[[ $(systemctl show "homekhelper-buildd@$healthy_job.service" -p ProtectSystem --value) == strict ]]
[[ $(systemctl show "homekhelper-buildd@$healthy_job.service" -p ReadWritePaths --value) == /var/lib ]]
systemctl is-active --quiet homekhelperd.service
wait_health
python3 - /var/lib/homekhelper/homekhelper.db "$token" <<'PY'
import sqlite3, sys
db, token = sys.argv[1:]
connection = sqlite3.connect(db)
assert connection.execute(
    "SELECT value FROM kv WHERE namespace=? AND key=?",
    ("buildd-activation-e2e", f"healthy-{token}"),
).fetchone() == ("committed",)
assert connection.execute(
    "SELECT value FROM kv WHERE namespace=? AND key=?",
    ("buildd-activation-e2e", f"rollback-{token}"),
).fetchone() is None
PY

submit_and_wait "$rollback_job" "$transfer_root/rollback" failed
[[ $(cat "$generation_root/current") == "$healthy_id" ]]
[[ ! -e $generation_root/activation-recovery.json && ! -L $generation_root/activation-recovery.json ]]
systemctl is-active --quiet homekhelperd.service
wait_health
python3 - /var/lib/homekhelper/homekhelper.db "$token" <<'PY'
import sqlite3, sys
db, token = sys.argv[1:]
connection = sqlite3.connect(db)
assert connection.execute(
    "SELECT value FROM kv WHERE namespace=? AND key=?",
    ("buildd-activation-e2e", f"healthy-{token}"),
).fetchone() == ("committed",)
assert connection.execute(
    "SELECT value FROM kv WHERE namespace=? AND key=?",
    ("buildd-activation-e2e", f"rollback-{token}"),
).fetchone() is None
PY
printf '%s\n' 'PASS: installed buildd activated a signed generation and Btrfs-rolled back the real HomeKhelper state subvolume after a failed daemon.'
REMOTE
