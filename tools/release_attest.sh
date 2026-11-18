#!/usr/bin/env bash
# Create and verify a production release signature against operator-pinned Ed25519 keys.
set -Eeuo pipefail

fail() {
    printf 'release attestation: %s\n' "$1" >&2
    exit 1
}

usage() {
    cat >&2 <<'EOF'
usage:
  release_attest.sh sign ARCHIVE MANIFEST SIGNATURE PRIVATE_KEY KEY_ID VERSION TARGET COMMIT
  release_attest.sh verify ARCHIVE MANIFEST SIGNATURE TRUST_DIRECTORY
  release_attest.sh fingerprint PUBLIC_KEY
  release_attest.sh trust-list TRUST_DIRECTORY
  release_attest.sh trust-add PUBLIC_KEY KEY_ID TRUST_DIRECTORY EXPECTED_SHA256_FINGERPRINT
  release_attest.sh trust-remove KEY_ID TRUST_DIRECTORY

Trust directory entries are named KEY_ID.pub.pem. Install and retain public keys out of band.
EOF
    exit 2
}

valid_key_id() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; }
valid_token() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$ ]]; }
valid_commit() { [[ $1 =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; }
is_safe_file() { [[ -f $1 && ! -L $1 ]]; }
is_safe_directory() { [[ -d $1 && ! -L $1 ]]; }
require_key_id() { valid_key_id "$1" || fail 'invalid key id'; }
path_owner_uid() {
    stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1"
}
path_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}
require_trust_directory() {
    local directory=$1 owner mode purpose=${2:-verify}
    is_safe_directory "$directory" || fail 'trust directory must be a real directory'
    owner=$(path_owner_uid "$directory")
    mode=$(path_mode "$directory")
    [[ $owner == 0 || $owner == "$EUID" ]] \
        || fail 'trust directory must be owned by root or the current user'
    (( (8#$mode & 0022) == 0 )) \
        || fail 'trust directory must not be group/world writable'
    if [[ $purpose == mutate && $owner != "$EUID" ]]; then
        fail 'trust directory mutations must be performed by its owner'
    fi
}
require_trusted_key_file() {
    local key=$1 directory_owner=$2 owner mode
    require_ed25519_public "$key"
    owner=$(path_owner_uid "$key")
    mode=$(path_mode "$key")
    [[ $owner == "$directory_owner" ]] || fail 'trusted key owner must match its trust directory'
    (( (8#$mode & 0022) == 0 )) || fail 'trusted key file must not be group/world writable'
}
sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}
validate_release_archive_metadata() {
    local archive=$1 version=$2 target=$3 commit=$4 package_name metadata_path entry_count metadata expected
    package_name="homekhelper-$version-$target"
    metadata_path="$package_name/RELEASE-METADATA.txt"
    command -v tar >/dev/null 2>&1 || fail 'tar is required to validate release metadata'
    entry_count=$(tar -tf "$archive" | awk -v wanted="$metadata_path" '$0 == wanted { count++ } END { print count + 0 }')
    [[ $entry_count == 1 ]] || fail 'release archive must contain exactly one matching RELEASE-METADATA.txt'
    metadata=$(tar -xOf "$archive" "$metadata_path") \
        || fail 'release archive metadata cannot be read'
    expected=$(printf 'format homekhelper-release-package-v1\nversion %s\ntarget %s\ncommit %s\ntag v%s' \
        "$version" "$target" "$commit" "$version")
    [[ $metadata == "$expected" ]] \
        || fail 'release archive metadata does not match the signed version, target, and commit'
}
public_key_fingerprint() {
    local key=$1
    if command -v sha256sum >/dev/null 2>&1; then
        openssl pkey -pubin -in "$key" -outform DER 2>/dev/null | sha256sum | cut -d ' ' -f 1
    else
        openssl pkey -pubin -in "$key" -outform DER 2>/dev/null | shasum -a 256 | cut -d ' ' -f 1
    fi
}
require_ed25519_public() {
    is_safe_file "$1" || fail "not a regular public-key file: $1"
    openssl pkey -pubin -in "$1" -text -noout 2>/dev/null \
        | grep -Fq 'ED25519 Public-Key' || fail "expected an Ed25519 public key: $1"
}

[[ $# -ge 1 ]] || usage
readonly action=$1
shift

case "$action" in
    fingerprint)
        [[ $# -eq 1 ]] || usage
        public_key=$1
        require_ed25519_public "$public_key"
        public_key_fingerprint "$public_key"
        ;;
    trust-list)
        [[ $# -eq 1 ]] || usage
        trust_directory=$1
        require_trust_directory "$trust_directory"
        trust_owner=$(path_owner_uid "$trust_directory")
        shopt -s nullglob dotglob
        trust_entries=("$trust_directory"/*)
        trusted_keys=("$trust_directory"/*.pub.pem)
        shopt -u nullglob dotglob
        # The trust directory is an explicit inventory. Do not hide unexpected files or
        # symlinks by listing only matching keys; an operator needs to notice drift.
        for entry in "${trust_entries[@]}"; do
            [[ $entry == *.pub.pem ]] || fail "unexpected entry in trust directory: $(basename -- "$entry")"
            key_id=${entry##*/}
            key_id=${key_id%.pub.pem}
            require_key_id "$key_id"
            require_trusted_key_file "$entry" "$trust_owner"
        done
        for trusted_key in "${trusted_keys[@]}"; do
            key_id=${trusted_key##*/}
            key_id=${key_id%.pub.pem}
            fingerprint=$(public_key_fingerprint "$trusted_key")
            printf '%s %s\n' "$key_id" "$fingerprint"
        done
        printf 'Trusted release keys: %s\n' "${#trusted_keys[@]}"
        ;;
    sign)
        [[ $# -eq 8 ]] || usage
        archive=$1 manifest=$2 signature=$3 private_key=$4 key_id=$5 version=$6 target=$7 commit=$8
        require_key_id "$key_id"
        valid_token "$version" || fail 'invalid release version'
        valid_token "$target" || fail 'invalid release target'
        valid_commit "$commit" || fail 'commit must be a full lowercase Git object id'
        is_safe_file "$archive" || fail "release archive must be a regular file: $archive"
        validate_release_archive_metadata "$archive" "$version" "$target" "$commit"
        is_safe_file "$private_key" || fail 'private signing key must be a regular, non-symlink file'
        key_mode=$(stat -c '%a' "$private_key" 2>/dev/null || stat -f '%Lp' "$private_key")
        (( (8#$key_mode & 077) == 0 )) || fail 'private signing key permissions must exclude group and other access'
        openssl pkey -in "$private_key" -text -noout 2>/dev/null \
            | grep -Fq 'ED25519 Private-Key' || fail 'expected an Ed25519 private key'
        [[ ! -e $manifest && ! -L $manifest && ! -e $signature && ! -L $signature ]] \
            || fail 'refusing to replace existing release evidence'
        archive_hash=$(sha256_file "$archive")
        temporary_manifest=''
        temporary_signature=''
        manifest_published=false
        evidence_complete=false
        cleanup() {
            [[ -z $temporary_manifest ]] || rm -f -- "$temporary_manifest"
            [[ -z $temporary_signature ]] || rm -f -- "$temporary_signature"
            if [[ $manifest_published == true && $evidence_complete != true ]]; then
                rm -f -- "$manifest"
            fi
        }
        trap cleanup EXIT
        temporary_manifest=$(mktemp "$(dirname -- "$manifest")/.homekhelper-manifest.XXXXXXXX")
        temporary_signature=$(mktemp "$(dirname -- "$signature")/.homekhelper-signature.XXXXXXXX")
        {
            printf 'format homekhelper-release-v1\n'
            printf 'key-id %s\n' "$key_id"
            printf 'version %s\n' "$version"
            printf 'target %s\n' "$target"
            printf 'commit %s\n' "$commit"
            printf 'archive-sha256 %s\n' "$archive_hash"
        } > "$temporary_manifest"
        openssl pkeyutl -sign -rawin -inkey "$private_key" \
            -in "$temporary_manifest" -out "$temporary_signature"
        chmod 0644 "$temporary_manifest" "$temporary_signature"
        mv -- "$temporary_manifest" "$manifest"
        temporary_manifest=''
        manifest_published=true
        mv -- "$temporary_signature" "$signature"
        temporary_signature=''
        evidence_complete=true
        trap - EXIT
        cleanup
        ;;
    verify)
        [[ $# -eq 4 ]] || usage
        archive=$1 manifest=$2 signature=$3 trust_directory=$4
        is_safe_file "$archive" && is_safe_file "$manifest" && is_safe_file "$signature" \
            || fail 'archive, manifest and signature must be regular non-symlink files'
        require_trust_directory "$trust_directory"
        mapfile -t fields < "$manifest"
        [[ ${#fields[@]} -eq 6 && ${fields[0]} == 'format homekhelper-release-v1' ]] \
            || fail 'unsupported or malformed release manifest'
        for index in 1 2 3 4 5; do
            [[ ${fields[$index]} != *$'\r'* ]] || fail 'manifest contains invalid line endings'
        done
        key_id=${fields[1]#key-id }
        version=${fields[2]#version }
        target=${fields[3]#target }
        commit=${fields[4]#commit }
        archive_hash=${fields[5]#archive-sha256 }
        [[ ${fields[1]} == "key-id $key_id" && ${fields[2]} == "version $version" \
            && ${fields[3]} == "target $target" && ${fields[4]} == "commit $commit" \
            && ${fields[5]} == "archive-sha256 $archive_hash" ]] || fail 'manifest fields are malformed'
        require_key_id "$key_id"
        valid_token "$version" && valid_token "$target" && valid_commit "$commit" \
            || fail 'manifest metadata is invalid'
        [[ $archive_hash =~ ^[0-9a-f]{64}$ ]] || fail 'manifest archive digest is invalid'
        validate_release_archive_metadata "$archive" "$version" "$target" "$commit"
        trusted_key="$trust_directory/$key_id.pub.pem"
        trust_owner=$(path_owner_uid "$trust_directory")
        require_trusted_key_file "$trusted_key" "$trust_owner"
        actual_hash=$(sha256_file "$archive")
        [[ $actual_hash == "$archive_hash" ]] || fail 'release archive digest does not match signed manifest'
        openssl pkeyutl -verify -rawin -pubin -inkey "$trusted_key" \
            -in "$manifest" -sigfile "$signature" >/dev/null \
            || fail 'release signature verification failed'
        printf 'Verified HomeKhelper %s release for %s (key %s, commit %s)\n' \
            "$version" "$target" "$key_id" "$commit"
        ;;
    trust-add)
        if [[ $# -eq 3 ]]; then
            fail 'trust-add now requires an independently verified SHA-256 fingerprint; run fingerprint PUBLIC_KEY and verify it over a separate trusted channel'
        fi
        [[ $# -eq 4 ]] || usage
        public_key=$1 key_id=$2 trust_directory=$3 expected_fingerprint=$4
        require_key_id "$key_id"
        [[ $expected_fingerprint =~ ^[0-9a-f]{64}$ ]] \
            || fail 'expected public-key fingerprint must be 64 lowercase hexadecimal characters'
        require_ed25519_public "$public_key"
        require_trust_directory "$trust_directory" mutate
        destination="$trust_directory/$key_id.pub.pem"
        [[ ! -e $destination && ! -L $destination ]] || fail "trust key already exists: $destination"
        temporary_key=$(mktemp "$trust_directory/.homekhelper-trust.XXXXXXXX")
        trap 'rm -f -- "$temporary_key"' EXIT
        install -m 0644 -- "$public_key" "$temporary_key"
        require_ed25519_public "$temporary_key"
        actual_fingerprint=$(public_key_fingerprint "$temporary_key")
        [[ $actual_fingerprint == "$expected_fingerprint" ]] \
            || fail 'public-key fingerprint does not match the independently verified fingerprint'
        mv -- "$temporary_key" "$destination"
        trap - EXIT
        ;;
    trust-remove)
        [[ $# -eq 2 ]] || usage
        key_id=$1 trust_directory=$2
        require_key_id "$key_id"
        require_trust_directory "$trust_directory" mutate
        trusted_key="$trust_directory/$key_id.pub.pem"
        trust_owner=$(path_owner_uid "$trust_directory")
        require_trusted_key_file "$trusted_key" "$trust_owner"
        rm -- "$trusted_key"
        ;;
    *) usage ;;
esac
