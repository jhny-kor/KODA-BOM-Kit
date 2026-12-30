#!/usr/bin/env bash
set -euo pipefail

repository=https://github.com/jhny-kor/KODA-BOM-Kit
tag_pattern='^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'

usage() {
    printf '%s\n' 'Usage: bash install.sh [--version vX.Y.Z] [--prefix DIR] [--replace]' \
        '       bash install.sh [--prefix DIR] --uninstall' \
        'The executable is installed in DIR/bin. The default DIR is $HOME/.local.'
}

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

tag=
prefix=
replace=false
uninstall=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) [[ $# -ge 2 && -n $2 ]] || fail 'Missing release version'
            tag=$2; shift 2 ;;
        --prefix) [[ $# -ge 2 && $2 == /* ]] || fail 'Use an absolute installation prefix'
            prefix=$2; shift 2 ;;
        --replace) replace=true; shift ;;
        --uninstall) uninstall=true; shift ;;
        --help|-h) usage; exit 0 ;;
        *) fail "Unknown option $1. Run bash install.sh --help." ;;
    esac
done

prefix=${prefix:-"${HOME:?Set HOME or use --prefix}/.local"}
[[ $prefix == /* ]] || fail 'Use an absolute installation prefix'
bin_dir=$prefix/bin
target=$bin_dir/koda-bom
if [[ -L $target || ( -e $target && ! -f $target ) ]]; then
    fail "Expected a regular file or unused path at $target"
fi

if $uninstall; then
    [[ -z $tag && $replace == false ]] || fail 'Use --uninstall with --prefix only'
    if [[ -f $target ]]; then
        rm -- "$target"
        printf 'Removed %s\n' "$target"
    else
        printf 'No installed executable at %s\n' "$target"
    fi
    exit 0
fi

if [[ -e $target && $replace == false ]]; then
    fail "An executable exists at $target. Use --replace to update it."
fi

case "$(uname -s)" in
    Linux) platform=linux ;;
    Darwin) platform=darwin ;;
    *) fail 'Supported operating systems are Linux and macOS' ;;
esac
case "$(uname -m)" in
    x86_64|amd64) architecture=amd64 ;;
    arm64|aarch64) architecture=arm64 ;;
    *) fail 'Supported CPU architectures are x86_64 and ARM64' ;;
esac
if command -v sha256sum >/dev/null 2>&1; then
    sha256=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
    sha256=(shasum -a 256)
else
    fail 'Install sha256sum or shasum before running this script'
fi
command -v curl >/dev/null 2>&1 || fail 'Install curl before running this script'

download=(curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https'
    --connect-timeout 15 --max-time 300)
if [[ -z $tag ]]; then
    latest=$("${download[@]}" --output /dev/null --write-out '%{url_effective}' "$repository/releases/latest")
    [[ $latest == "$repository/releases/tag/"* ]] || fail 'Could not resolve the latest stable GitHub release'
    tag=${latest#"$repository/releases/tag/"}
fi
[[ $tag =~ $tag_pattern ]] || fail 'Expected a stable release version such as v1.2.3'

asset=koda-bom-$platform-$architecture
url=$repository/releases/download/$tag/$asset
mkdir -p -- "$bin_dir"
stage=$(mktemp -d "$bin_dir/.koda-bom-install.XXXXXXXX")
cleanup() {
    rm -f -- "$stage/binary" "$stage/checksum"
    rmdir -- "$stage"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

"${download[@]}" --output "$stage/checksum" "$url.sha256" ||
    fail "Could not download the checksum for $asset. Release assets may still be building."
checksum=$(cat -- "$stage/checksum")
expected=${checksum:0:64}
[[ $expected =~ ^[0-9a-f]{64}$ && ${checksum:64} == "  $asset" ]] ||
    fail 'Invalid SHA-256 checksum file'
"${download[@]}" --output "$stage/binary" "$url"
actual=$("${sha256[@]}" < "$stage/binary")
[[ ${actual%% *} == "$expected" ]] || fail 'SHA-256 checksum mismatch'

chmod 0755 "$stage/binary"
if [[ -L $target || ( -e $target && ! -f $target ) ]]; then
    fail "Expected a regular file or unused path at $target"
fi
if $replace; then
    mv -f -- "$stage/binary" "$target"
else
    # A same-directory link installs atomically and fails if a file appeared.
    ln -- "$stage/binary" "$target"
fi

printf 'Installed %s at %s\n' "$tag" "$target"
if [[ $platform == linux ]]; then
    printf 'Run: %q\n' "$target"
else
    printf 'Run: %q platform-inventory --output-dir ./bom-output\n' "$target"
fi
