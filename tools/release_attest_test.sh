#!/usr/bin/env bash
# Focused signature, trust-rotation and tamper checks; uses only temporary files.
set -Eeuo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly tool="$root_directory/tools/release_attest.sh"
readonly temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-release-attest.XXXXXXXX")
trap 'rm -rf -- "$temporary_directory"' EXIT

mkdir -- "$temporary_directory/trust"
readonly release_commit=0123456789abcdef0123456789abcdef01234567
readonly next_release_commit=1123456789abcdef0123456789abcdef01234567
create_release_archive() {
    local version=$1 commit=$2 archive=$3 package
    package="homekhelper-$version-linux-x86_64"
    mkdir -p -- "$temporary_directory/$package/artifacts"
    printf 'format homekhelper-release-package-v1\nversion %s\ntarget linux-x86_64\ncommit %s\ntag v%s\n' \
        "$version" "$commit" "$version" > "$temporary_directory/$package/RELEASE-METADATA.txt"
    printf 'artifact payload\n' > "$temporary_directory/$package/artifacts/homekhelperd"
    tar -cf "$archive" -C "$temporary_directory" "$package"
    rm -rf -- "$temporary_directory/$package"
}
create_release_archive v1.0.0 "$release_commit" "$temporary_directory/release.tar"
create_release_archive v1.0.1 "$next_release_commit" "$temporary_directory/next-release.tar"
openssl genpkey -algorithm ED25519 -out "$temporary_directory/release-key.pem"
chmod 0600 "$temporary_directory/release-key.pem"
openssl pkey -in "$temporary_directory/release-key.pem" -pubout \
    -out "$temporary_directory/release-key.pub.pem"

readonly release_fingerprint=$("$tool" fingerprint "$temporary_directory/release-key.pub.pem")
if "$tool" trust-add "$temporary_directory/release-key.pub.pem" wrong-fingerprint \
    "$temporary_directory/trust" "$(printf '0%.0s' {1..64})" >/dev/null 2>&1; then
    printf '%s\n' 'trust management accepted a public key with an incorrect expected fingerprint' >&2
    exit 1
fi
[[ ! -e $temporary_directory/trust/wrong-fingerprint.pub.pem ]]
if "$tool" trust-add "$temporary_directory/release-key.pub.pem" legacy \
    "$temporary_directory/trust" > /dev/null 2> "$temporary_directory/legacy-import.err"; then
    printf '%s\n' 'trust management accepted the legacy import command without a fingerprint' >&2
    exit 1
fi
grep --fixed-strings --quiet 'trust-add now requires an independently verified SHA-256 fingerprint' \
    "$temporary_directory/legacy-import.err"

"$tool" trust-add "$temporary_directory/release-key.pub.pem" release-2026 \
    "$temporary_directory/trust" "$release_fingerprint"
"$tool" trust-list "$temporary_directory/trust" > "$temporary_directory/trust-list-one.out"
grep -Fxq "release-2026 $release_fingerprint" "$temporary_directory/trust-list-one.out"
grep -Fxq 'Trusted release keys: 1' "$temporary_directory/trust-list-one.out"
"$tool" sign "$temporary_directory/release.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/release-key.pem" \
    release-2026 v1.0.0 linux-x86_64 "$release_commit"
"$tool" verify "$temporary_directory/release.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/trust" >/dev/null
if "$tool" sign "$temporary_directory/release.tar" "$temporary_directory/mismatch.manifest" \
    "$temporary_directory/mismatch.sig" "$temporary_directory/release-key.pem" \
    release-2026 v9.9.9 linux-x86_64 "$release_commit" >/dev/null 2>&1; then
    printf '%s\n' 'release signing accepted metadata that disagrees with the package' >&2
    exit 1
fi
[[ ! -e $temporary_directory/mismatch.manifest && ! -e $temporary_directory/mismatch.sig ]]
printf 'format homekhelper-release-v1\nkey-id release-2026\nversion v9.9.9\ntarget linux-x86_64\ncommit %s\narchive-sha256 %s\n' \
    "$release_commit" "$(sha256sum "$temporary_directory/release.tar" | cut -d ' ' -f 1)" \
    > "$temporary_directory/mismatch.manifest"
openssl pkeyutl -sign -rawin -inkey "$temporary_directory/release-key.pem" \
    -in "$temporary_directory/mismatch.manifest" -out "$temporary_directory/mismatch.sig"
if "$tool" verify "$temporary_directory/release.tar" "$temporary_directory/mismatch.manifest" \
    "$temporary_directory/mismatch.sig" "$temporary_directory/trust" >/dev/null 2>&1; then
    printf '%s\n' 'release verification accepted a valid signature with mismatched package metadata' >&2
    exit 1
fi

# If the second evidence file cannot be staged, remove the first temporary file as well.
mkdir -- "$temporary_directory/evidence-manifest"
if "$tool" sign "$temporary_directory/release.tar" \
    "$temporary_directory/evidence-manifest/release.manifest" \
    "$temporary_directory/missing-signature-directory/release.sig" \
    "$temporary_directory/release-key.pem" release-failure v1.0.0 linux-x86_64 \
    "$release_commit" >/dev/null 2>&1; then
    printf '%s\n' 'release signing succeeded without a signature output directory' >&2
    exit 1
fi
[[ -z $(find "$temporary_directory/evidence-manifest" -mindepth 1 -maxdepth 1 -print -quit) ]]

# If publishing the signature fails after the manifest rename, remove the orphan manifest.
mkdir -- "$temporary_directory/failing-mv"
cat > "$temporary_directory/failing-mv/mv" <<'STUB'
#!/usr/bin/env bash
for argument in "$@"; do
    if [[ $argument == */publish-failure.sig ]]; then
        exit 1
    fi
done
exec /usr/bin/mv "$@"
STUB
chmod 0755 "$temporary_directory/failing-mv/mv"
if PATH="$temporary_directory/failing-mv:$PATH" "$tool" sign \
    "$temporary_directory/release.tar" "$temporary_directory/publish-failure.manifest" \
    "$temporary_directory/publish-failure.sig" "$temporary_directory/release-key.pem" \
    release-failure v1.0.0 linux-x86_64 \
    "$release_commit" >/dev/null 2>&1; then
    printf '%s\n' 'release signing ignored a failed signature publication' >&2
    exit 1
fi
[[ ! -e $temporary_directory/publish-failure.manifest ]]
[[ ! -e $temporary_directory/publish-failure.sig ]]
[[ -z $(find "$temporary_directory" -maxdepth 1 -name '.homekhelper-*' -print -quit) ]]

# Rotation accepts old and new signer roots together before the old root is revoked.
openssl genpkey -algorithm ED25519 -out "$temporary_directory/next-release-key.pem"
chmod 0600 "$temporary_directory/next-release-key.pem"
openssl pkey -in "$temporary_directory/next-release-key.pem" -pubout \
    -out "$temporary_directory/next-release-key.pub.pem"
readonly next_fingerprint=$("$tool" fingerprint "$temporary_directory/next-release-key.pub.pem")
"$tool" trust-add "$temporary_directory/next-release-key.pub.pem" release-2027 \
    "$temporary_directory/trust" "$next_fingerprint"
"$tool" trust-list "$temporary_directory/trust" > "$temporary_directory/trust-list-rotated.out"
grep -Fxq "release-2026 $release_fingerprint" "$temporary_directory/trust-list-rotated.out"
grep -Fxq "release-2027 $next_fingerprint" "$temporary_directory/trust-list-rotated.out"
grep -Fxq 'Trusted release keys: 2' "$temporary_directory/trust-list-rotated.out"
touch -- "$temporary_directory/trust/.unexpected"
if "$tool" trust-list "$temporary_directory/trust" >/dev/null 2>&1; then
    printf '%s\n' 'trust inventory ignored an unexpected hidden trust-root entry' >&2
    exit 1
fi
rm -- "$temporary_directory/trust/.unexpected"
"$tool" sign "$temporary_directory/next-release.tar" "$temporary_directory/next.manifest" \
    "$temporary_directory/next.sig" "$temporary_directory/next-release-key.pem" \
    release-2027 v1.0.1 linux-x86_64 "$next_release_commit"
"$tool" verify "$temporary_directory/release.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/trust" >/dev/null
"$tool" verify "$temporary_directory/next-release.tar" "$temporary_directory/next.manifest" \
    "$temporary_directory/next.sig" "$temporary_directory/trust" >/dev/null

# A locally writable trust root lets another account replace the key and must never be accepted.
mkdir -- "$temporary_directory/insecure-trust"
cp -- "$temporary_directory/release-key.pub.pem" \
    "$temporary_directory/insecure-trust/release-2026.pub.pem"
chmod 0777 "$temporary_directory/insecure-trust"
if "$tool" verify "$temporary_directory/release.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/insecure-trust" >/dev/null 2>&1; then
    printf '%s\n' 'release verification accepted a group/world-writable trust directory' >&2
    exit 1
fi
if "$tool" trust-add "$temporary_directory/release-key.pub.pem" rejected \
    "$temporary_directory/insecure-trust" "$release_fingerprint" >/dev/null 2>&1; then
    printf '%s\n' 'trust management accepted a group/world-writable directory' >&2
    exit 1
fi
chmod 0700 "$temporary_directory/insecure-trust"
chmod 0666 "$temporary_directory/insecure-trust/release-2026.pub.pem"
if "$tool" verify "$temporary_directory/release.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/insecure-trust" >/dev/null 2>&1; then
    printf '%s\n' 'release verification accepted a writable trusted key' >&2
    exit 1
fi

printf 'tampered\n' >> "$temporary_directory/release.tar"
if "$tool" verify "$temporary_directory/release.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/trust" >/dev/null 2>&1; then
    printf '%s\n' 'tampered release archive was accepted' >&2
    exit 1
fi
create_release_archive v1.0.0 "$release_commit" "$temporary_directory/release.tar"
"$tool" trust-remove release-2026 "$temporary_directory/trust"
if "$tool" verify "$temporary_directory/release.tar" "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig" "$temporary_directory/trust" >/dev/null 2>&1; then
    printf '%s\n' 'release was accepted after signer revocation' >&2
    exit 1
fi
"$tool" verify "$temporary_directory/next-release.tar" "$temporary_directory/next.manifest" \
    "$temporary_directory/next.sig" "$temporary_directory/trust" >/dev/null
printf '%s\n' 'release attestation signing, trust permissions, overlap rotation, tamper rejection and revocation passed.'
