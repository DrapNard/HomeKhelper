#!/usr/bin/env bash
# Install reviewed, pre-built artifacts. This does not create or format APFS volumes.
set -euo pipefail
umask 022

readonly service_user='homekhelper'
service_group='homekhelper'
readonly managed_directory='/Library/Application Support/HomeKhelper'
readonly state_directory="$managed_directory/state"
readonly generation_directory="$managed_directory/generations"
readonly binary_directory='/usr/local/libexec'
readonly plist_directory='/Library/LaunchDaemons'
artifacts=''
enable_services=false

fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
while (($#)); do
    case "$1" in
        --artifacts) (($# >= 2)) || fail '--artifacts requires a directory'; artifacts=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --help) printf '%s\n' 'Usage: sudo packaging/install-macos.sh --artifacts DIRECTORY [--enable]'; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done
[[ $EUID -eq 0 ]] || fail 'run this installer as root'
[[ $(uname -s) == Darwin ]] || fail 'this installer supports macOS only'
[[ -n $artifacts && -d $artifacts && ! -L $artifacts ]] || fail '--artifacts must be a non-symbolic-link directory'
state_device=$(df -P '/Library/Application Support' | awk 'NR == 2 {print $1}')
[[ $state_device =~ ^/dev/disk[0-9]+(s[0-9]+)*$ ]] || fail 'cannot resolve managed state filesystem device'
filesystem=$(diskutil info -plist "$state_device" | /usr/bin/plutil -extract FilesystemType raw -)
[[ $filesystem == apfs ]] || fail "HomeKhelper managed state requires APFS; found $filesystem"
for binary in homekhelperd homekhelper-privileged homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    [[ -f "$artifacts/$binary" && ! -L "$artifacts/$binary" && -x "$artifacts/$binary" ]] || fail "missing executable artifact: $binary"
done
template_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
for label in org.homekhelper.daemon org.homekhelper.privileged org.homekhelper.generation-resolver; do
    [[ -f "$template_directory/launchd/$label.plist" && ! -L "$template_directory/launchd/$label.plist" ]] || fail "missing plist: $label"
    /usr/bin/plutil -lint "$template_directory/launchd/$label.plist"
done

# The whole chain protecting executable links must be root-owned and non-writable
# by the daemon. A root-owned child inside a daemon-owned parent is insufficient.
check_directory() {
    local directory=$1 owner mode
    [[ ! -L $directory ]] || fail "symbolic-link installation directory: $directory"
    [[ ! -e $directory || -d $directory ]] || fail "not a directory: $directory"
    if [[ -d $directory ]]; then
        owner=$(stat -f '%u' "$directory")
        mode=$(stat -f '%Lp' "$directory")
        [[ $owner == 0 && $((8#$mode & 0022)) == 0 ]] || fail "directory must be root-owned and not group/world writable: $directory"
    fi
}
for directory in /Library '/Library/Application Support' "$managed_directory" "$generation_directory" /usr /usr/local "$binary_directory" "$plist_directory"; do
    check_directory "$directory"
done
for binary in homekhelperd homekhelper-privileged homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    [[ ! -L "$binary_directory/$binary" ]] || fail "installed binary must not be a symbolic link: $binary"
done
for label in org.homekhelper.daemon org.homekhelper.privileged org.homekhelper.generation-resolver; do
    [[ ! -L "$plist_directory/$label.plist" ]] || fail "installed plist must not be a symbolic link: $label"
done
[[ ! -e "$managed_directory/homekhelper.db" ]] || fail 'legacy state detected: stop the services and migrate daemon data to HomeKhelper/state before installation; never recursively chown generations'
[[ ! -L $state_directory && ! -L "$state_directory/files" && ! -L "$state_directory/build-inbox" && ! -L "$managed_directory/build-results" ]] || fail 'state and generation result directories must not be symbolic links'

# Never overwrite a user's UID or GID. Existing account records must already be a
# dedicated non-root service identity. Fresh identities receive unused IDs only.
user_exists=false
group_exists=false
dscl . -read "/Users/$service_user" >/dev/null 2>&1 && user_exists=true
dscl . -read "/Groups/$service_group" >/dev/null 2>&1 && group_exists=true
if [[ $user_exists == true ]]; then
    service_uid=$(dscl . -read "/Users/$service_user" UniqueID | awk '{print $2}')
    service_gid=$(dscl . -read "/Users/$service_user" PrimaryGroupID | awk '{print $2}')
    service_shell=$(dscl . -read "/Users/$service_user" UserShell | awk '{print $2}')
    [[ $service_uid =~ ^[0-9]+$ && $service_uid -gt 0 && $service_gid =~ ^[0-9]+$ && $service_gid -gt 0 ]] || fail 'existing service account is invalid'
    [[ $service_shell == /usr/bin/false || $service_shell == /usr/sbin/nologin ]] || fail 'existing account is not a disabled-login service account'
    service_group=$(id -gn "$service_user")
    [[ $(dscl . -read "/Groups/$service_group" PrimaryGroupID | awk '{print $2}') == "$service_gid" ]] || fail 'existing service account and group IDs do not match'
    if ! dscl . -read "/Users/$service_user" NFSHomeDirectory >/dev/null 2>&1; then
        dscl . -create "/Users/$service_user" NFSHomeDirectory "$state_directory"
    fi
else
    [[ $group_exists == false ]] || fail 'group exists without service user; provision a reviewed service account first'
    service_uid=''
    for candidate in {400..499}; do
        if [[ -z $(dscl . -search /Users UniqueID "$candidate") && -z $(dscl . -search /Groups PrimaryGroupID "$candidate") ]]; then
            service_uid=$candidate
            break
        fi
    done
    [[ -n $service_uid ]] || fail 'no unused service identity ID in 400..499'
    service_gid=$service_uid
    dscl . -create "/Groups/$service_group"
    dscl . -create "/Groups/$service_group" PrimaryGroupID "$service_gid"
    dscl . -create "/Users/$service_user"
    dscl . -create "/Users/$service_user" UniqueID "$service_uid"
    dscl . -create "/Users/$service_user" PrimaryGroupID "$service_gid"
    dscl . -create "/Users/$service_user" UserShell /usr/bin/false
    dscl . -create "/Users/$service_user" NFSHomeDirectory "$state_directory"
    dscl . -create "/Users/$service_user" IsHidden 1
    dscl . -create "/Users/$service_user" Password '*'
fi

# Stop only loaded HomeKhelper jobs before replacing their fixed binaries/plists.
for label in org.homekhelper.daemon org.homekhelper.privileged org.homekhelper.generation-resolver; do
    if launchctl print "system/$label" >/dev/null 2>&1; then
        launchctl bootout "system/$label"
    fi
done
install -d -o root -g wheel -m 0755 "$binary_directory" "$managed_directory" "$generation_directory"
install -d -o root -g wheel -m 0755 "$managed_directory/build-results"
install -d -o "$service_user" -g "$service_group" -m 0700 "$state_directory" "$state_directory/files" "$state_directory/build-inbox"
for binary in homekhelperd homekhelper-privileged homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    install -o root -g wheel -m 0755 "$artifacts/$binary" "$binary_directory/$binary"
done
for label in org.homekhelper.daemon org.homekhelper.privileged org.homekhelper.generation-resolver; do
    install -o root -g wheel -m 0644 "$template_directory/launchd/$label.plist" "$plist_directory/$label.plist"
done
"$binary_directory/homekhelper-generation-resolver" --generation-root "$generation_directory" --runtime-link "$managed_directory/current-daemon" --fallback-daemon "$binary_directory/homekhelperd"
if [[ $enable_services == true ]]; then
    launchctl bootstrap system "$plist_directory/org.homekhelper.generation-resolver.plist"
    launchctl bootstrap system "$plist_directory/org.homekhelper.privileged.plist"
    launchctl bootstrap system "$plist_directory/org.homekhelper.daemon.plist"
    launchctl print system/org.homekhelper.privileged >/dev/null
    launchctl print system/org.homekhelper.daemon >/dev/null
fi
printf '%s\n' 'HomeKhelper macOS installation completed.'
