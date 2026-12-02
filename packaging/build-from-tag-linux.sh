#!/usr/bin/env bash
# Build a public GitHub tag on Debian/Fedora/Arch without running build steps as root.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper Linux source installer: %s\n' "$1" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail 'run the source installer as root'
[[ $# -ge 3 && $# -le 4 ]] || fail 'expected VERSION PROFILE BUILD_JOBS [--enable]'
version=$1
profile=$2
build_jobs=$3
enable_services=${4:-}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] \
    || fail 'version must be a release tag version such as 0.0.1-alpha.4'
[[ $profile == minimal || $profile == max ]] || fail 'profile must be minimal or max'
[[ -z $enable_services || $enable_services == --enable ]] || fail 'unknown option'
[[ $build_jobs == auto || $build_jobs =~ ^[1-9][0-9]{0,3}$ ]] \
    || fail 'build job count must be auto or a positive integer no greater than 9999'
[[ -r /etc/os-release ]] || fail 'cannot identify the operating system'
# shellcheck source=/dev/null
source /etc/os-release
[[ $(findmnt --noheadings --output FSTYPE --target /var/lib | tr -d '[:space:]') == btrfs ]] \
    || fail 'HomeKhelper managed state requires Btrfs on /var/lib'

for command_name in useradd userdel runuser install; do
    command -v "$command_name" >/dev/null 2>&1 || fail "required command is missing: $command_name"
done
nologin_shell=$(command -v nologin) || fail 'the nologin account shell is required'
package_manager_helper="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/linux-package-manager.sh"
[[ -f $package_manager_helper && ! -L $package_manager_helper ]] \
    || fail 'Linux package-manager helper is missing beside the source installer'
# shellcheck source=packaging/linux-package-manager.sh
source "$package_manager_helper"
homekhelper_install_packages build \
    || fail 'could not install toolchains and native libraries needed for the source build'
for command_name in git curl; do
    command -v "$command_name" >/dev/null 2>&1 || fail "required command is missing after package installation: $command_name"
done

readonly workspace=$(mktemp -d /var/tmp/homekhelper-source-install.XXXXXXXX)
readonly build_user="homekhelper-build-$$"
readonly build_home="$workspace/build"
readonly secure_installer="$workspace/installer"
readonly artifacts="$workspace/artifacts"
readonly rustup_init="$workspace/rustup-init"
created_user=false
cleanup() {
    local status=$?
    trap - EXIT
    if [[ $created_user == true ]]; then
        userdel -- "$build_user" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$workspace"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

useradd --system --user-group --home-dir "$build_home" --no-create-home \
    --shell "$nologin_shell" "$build_user"
created_user=true
install --directory --owner "$build_user" --group "$build_user" --mode 0700 "$build_home"
install --directory --owner root --group root --mode 0755 "$secure_installer"
install --directory --owner root --group root --mode 0700 "$artifacts"

case "$(uname -m)" in
    x86_64) rust_host=x86_64-unknown-linux-gnu ;;
    aarch64|arm64) rust_host=aarch64-unknown-linux-gnu ;;
    *) fail "unsupported source-build architecture: $(uname -m)" ;;
esac
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --max-redirs 3 \
    --output "$rustup_init" \
    "https://static.rust-lang.org/rustup/dist/$rust_host/rustup-init"
chmod 0755 "$rustup_init"
chown "$build_user:$build_user" "$rustup_init"

runuser -u "$build_user" -- env \
    HOME="$build_home" CARGO_HOME="$build_home/.cargo" RUSTUP_HOME="$build_home/.rustup" \
    "$rustup_init" -y --no-modify-path --profile minimal --default-toolchain 1.97.1

readonly source_tree="$build_home/HomeKhelper"
runuser -u "$build_user" -- env HOME="$build_home" \
    git clone --depth 1 --branch "v$version" \
        https://github.com/DrapNard/HomeKhelper.git "$source_tree"
source_version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$source_tree/Cargo.toml" | head -n 1)
[[ $source_version == "$version" ]] \
    || fail "tag v$version contains workspace version ${source_version:-unknown}"

# Keep the root-executed installer templates outside the builder's writable tree.
cp -a -- "$source_tree/packaging" "$secure_installer/"
cp -a -- "$source_tree/tools/installed_diagnostics.sh" "$secure_installer/tools-installed-diagnostics.sh"
chmod -R go-w "$secure_installer"
install --directory --owner root --group root --mode 0755 "$secure_installer/packaging"
install --directory --owner root --group root --mode 0755 "$secure_installer/tools"
mv -- "$secure_installer/tools-installed-diagnostics.sh" \
    "$secure_installer/tools/installed_diagnostics.sh"
chmod 0755 "$secure_installer/packaging/install-debian.sh" \
    "$secure_installer/packaging/recover-debian-install.sh" \
    "$secure_installer/tools/installed_diagnostics.sh"
if [[ -f $secure_installer/packaging/install-arch.sh \
    && ! -L $secure_installer/packaging/install-arch.sh ]]; then
    chmod 0755 "$secure_installer/packaging/install-arch.sh"
elif [[ ${ID:-} == arch ]]; then
    fail "tag v$version has no Arch installer yet; use a newer release tag"
fi

if [[ $build_jobs == auto ]]; then
    if command -v nproc >/dev/null 2>&1; then
        build_jobs=$(nproc)
    else
        build_jobs=$(getconf _NPROCESSORS_ONLN)
    fi
fi
[[ $build_jobs =~ ^[1-9][0-9]{0,3}$ ]] || fail 'could not determine a valid available CPU count'
printf 'Building HomeKhelper v%s from the public GitHub tag with %s jobs.\n' \
    "$version" "$build_jobs"
runuser -u "$build_user" -- env \
    HOME="$build_home" CARGO_HOME="$build_home/.cargo" RUSTUP_HOME="$build_home/.rustup" \
    PATH="$build_home/.cargo/bin:/usr/bin:/bin" CARGO_BUILD_JOBS="$build_jobs" \
    CMAKE_BUILD_PARALLEL_LEVEL="$build_jobs" MAKEFLAGS="-j$build_jobs" \
    cargo +1.97.1 build --release --workspace --locked --jobs "$build_jobs" \
    --manifest-path "$source_tree/Cargo.toml"

for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    [[ -x $source_tree/target/release/$binary ]] || fail "source build did not produce $binary"
    install -m 0755 -- "$source_tree/target/release/$binary" "$artifacts/$binary"
done
if [[ -x $source_tree/target/release/homekhelper-wasm-component-worker ]]; then
    install -m 0755 -- "$source_tree/target/release/homekhelper-wasm-component-worker" \
        "$artifacts/homekhelper-wasm-component-worker"
fi

installer_arguments=(--artifacts "$artifacts")
if grep --fixed-strings --quiet -- '--profile)' "$secure_installer/packaging/install-debian.sh"; then
    installer_arguments+=(--profile "$profile")
elif [[ $profile == minimal ]]; then
    fail "tag v$version predates plugin profiles; use --profile max or a newer tag"
fi
[[ $enable_services != --enable ]] || installer_arguments+=(--enable)
"$secure_installer/packaging/install-debian.sh" "${installer_arguments[@]}"
