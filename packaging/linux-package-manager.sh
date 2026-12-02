#!/usr/bin/env bash
# Shared Debian/Fedora/Arch package setup for HomeKhelper's Linux bootstrap and source builder.
set -Eeuo pipefail

homekhelper_load_distribution() {
    [[ -r /etc/os-release ]] || { printf 'cannot identify Linux distribution\n' >&2; return 1; }
    # shellcheck source=/dev/null
    source /etc/os-release
    case "${ID:-}" in
        debian|fedora|arch) ;;
        *) printf 'supported distributions: Debian, Fedora and Arch Linux (found %s)\n' "${ID:-unknown}" >&2; return 1 ;;
    esac
}

homekhelper_install_packages() {
    local purpose=${1:?package purpose required} openssl_runtime
    homekhelper_load_distribution
    case "$purpose" in runtime|build) ;; *) printf 'unknown package profile: %s\n' "$purpose" >&2; return 1 ;; esac

    case "$ID" in
        debian)
            [[ ${VERSION_ID:-} == 13* ]] || { printf 'HomeKhelper packages currently target Debian 13\n' >&2; return 1; }
            if [[ $purpose == build ]]; then
                export DEBIAN_FRONTEND=noninteractive
                apt-get update
                apt-get install --yes --no-install-recommends acl btrfs-progs build-essential ca-certificates \
                    cmake curl git libssl-dev login passwd pkg-config python3 util-linux
            else
                export DEBIAN_FRONTEND=noninteractive
                apt-get update
                apt-get install --yes --no-install-recommends acl btrfs-progs ca-certificates curl \
                    libssl3t64 python3 util-linux
            fi
            ;;
        fedora)
            if [[ ${VERSION_ID:-0} =~ ^[0-9]+$ ]] && (( VERSION_ID >= 45 )); then
                openssl_runtime=openssl3-libs
            else
                openssl_runtime=openssl-libs
            fi
            if [[ $purpose == build ]]; then
                dnf install --assumeyes acl btrfs-progs ca-certificates cmake curl gcc gcc-c++ git \
                    make "$openssl_runtime" openssl-devel pkgconf-pkg-config python3 shadow-utils util-linux
            else
                dnf install --assumeyes acl btrfs-progs ca-certificates curl "$openssl_runtime" \
                    python3 util-linux
            fi
            ;;
        arch)
            if [[ $purpose == build ]]; then
                local arch_packages=(acl btrfs-progs ca-certificates cmake curl git openssl pkgconf python shadow util-linux)
                local need_packages=false package
                for package in "${arch_packages[@]}"; do
                    pacman --query "$package" >/dev/null 2>&1 || need_packages=true
                done
                command -v gcc >/dev/null && command -v g++ >/dev/null && command -v make >/dev/null \
                    || need_packages=true
                if [[ $need_packages == true ]]; then
                    # Arch requires a full sync/upgrade when installing packages to avoid partial upgrades.
                    pacman --sync --refresh --sysupgrade --needed "${arch_packages[@]}" base-devel
                fi
            else
                local arch_packages=(acl btrfs-progs ca-certificates curl openssl python util-linux)
                local need_packages=false package
                for package in "${arch_packages[@]}"; do
                    pacman --query "$package" >/dev/null 2>&1 || need_packages=true
                done
                if [[ $need_packages == true ]]; then
                    # Arch requires a full sync/upgrade when installing packages to avoid partial upgrades.
                    pacman --sync --refresh --sysupgrade --needed "${arch_packages[@]}"
                fi
            fi
            ;;
    esac
}
