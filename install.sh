#!/usr/bin/env bash
set -euo pipefail
# Preserve a stricter caller umask and prevent group-writable activation files.
caller_umask=$(umask)
umask "$(printf '%04o' "$(( 8#$caller_umask | 022 ))")"

repository=https://github.com/jhny-kor/KODA-BOM-Kit
tag_pattern='^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'

usage() {
    printf '%s\n' 'Usage: bash install.sh [--version vX.Y.Z] [--prefix DIR] [--replace]' \
        '       bash install.sh [--prefix DIR] --uninstall' \
        'The command is installed in DIR/bin. The default DIR is $HOME/.local.' \
        'The installer registers that directory for new Bash and Zsh sessions.' \
        'Use DIR/libexec/koda-bom/path.sh to activate the command in an open shell.'
}

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

warn() {
    printf '%s\n' "$1" >&2
}

# Render a single argument for POSIX shell code, including when it contains quotes.
quote() {
    local value=$1
    printf "'"
    while [[ $value == *"'"* ]]; do
        printf '%s' "${value%%\'*}" "'\\''"
        value=${value#*\'}
    done
    printf "%s'" "$value"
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

if $uninstall; then
    [[ -z $tag && $replace == false ]] || fail 'Use --uninstall with --prefix only'
fi
prefix=${prefix:-"${HOME:?Set HOME or use --prefix}/.local"}
case "$prefix" in
    *:*|*$'\r'*|*$'\n'*) fail 'The installation prefix cannot contain a colon or newline' ;;
    /*) ;;
    *) fail 'Use an absolute installation prefix' ;;
esac
while [[ $prefix == */ ]]; do prefix=${prefix%/}; done
bin_dir=$prefix/bin
target=$bin_dir/koda-bom
private=$prefix/libexec/koda-bom
activation=$private/path.sh
deactivation=$private/unpath.sh
receipt=$private/installation
bin_word=$(quote "$bin_dir")
activation_word=$(quote "$activation")
path_id=$(printf '%s' "$bin_dir" | cksum)
path_flag=_KODA_BOM_PATH_ADDED_${path_id%% *}
begin="# >>> KODA BOM Kit PATH for $bin_word >>>"
end="# <<< KODA BOM Kit PATH for $bin_word <<<"
# The leading separator is part of the block so uninstall can restore files
# whose original last line had no newline.
block=$(printf '\n%s\nif [ -r %s ]; then\n    . %s\nfi\n%s' "$begin" "$activation_word" "$activation_word" "$end")
block=$block$'\n'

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
asset=koda-bom-$platform-$architecture
case "$asset" in
    # SHA-256 of each original v0.2.0 standalone release asset. These installs
    # predate the receipt and can still be upgraded or removed safely.
    koda-bom-linux-amd64) legacy=bfb68e128a3658419c975283e6a949bfd5e4d1666f23c25a0e630950947f7052 ;;
    koda-bom-linux-arm64) legacy=3a2415600c3c8a08feb349a8e18a8bc3e652e559b29c6281971127744050888e ;;
    koda-bom-darwin-amd64) legacy=c2d03863e418b2681db5d87a51a88aac8e31509d96831671ec39d64c3527261a ;;
    koda-bom-darwin-arm64) legacy=81f2dd0aaa8fdb2e9dd6b0d9d579378edfdac29ec6b77dd9102287112b144829 ;;
esac
if [[ $platform == darwin ]]; then
    binary=$private/koda-bom
else
    binary=$target
fi

if command -v sha256sum >/dev/null 2>&1; then
    sha256=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
    sha256=(shasum -a 256)
else
    fail 'Install sha256sum or shasum before running this script'
fi

digest() {
    local result
    result=$("${sha256[@]}" < "$1") || return
    printf '%s' "${result%% *}"
}

render_activation() {
    printf 'case ":${PATH-}:" in\n    *:%s:*) ;;\n    *) PATH="${PATH:+$PATH:}"%s; export PATH; %s=1 ;;\nesac\n' \
        "$bin_word" "$bin_word" "$path_flag"
}

render_deactivation() {
    printf 'if [ "${%s-}" = 1 ]; then\n' "$path_flag"
    printf '    case "${PATH-}" in\n'
    # Match the last occurrence. Preserve a matching entry added after this
    # installer by removing at most one path component.
    printf '        *:%s) PATH=${PATH%%:%s} ;;\n' "$bin_word" "$bin_word"
    printf '        *:%s:*) PATH=${PATH%%:%s:*}:${PATH##*:%s:} ;;\n' "$bin_word" "$bin_word" "$bin_word"
    printf '        %s:*) PATH=${PATH#%s:} ;;\n' "$bin_word" "$bin_word"
    printf '        %s) PATH= ;;\n' "$bin_word"
    printf '    esac\n    unset %s\nfi\n' "$path_flag"
}

render_wrapper() {
    printf '%s\n' '#!/bin/sh' '# Installed by KODA BOM Kit.' \
        'if [ "$#" -eq 0 ]; then' '    set -- platform-inventory --output-dir ./bom-output' 'fi'
    printf 'exec %s "$@"\n' "$(quote "$binary")"
}

safe_profile_path() {
    local mode
    [[ ! -L $1 && -O $1 ]] || return 1
    if [[ $platform == darwin ]]; then
        mode=$(stat -f '%Lp' "$1") || return 1
    else
        mode=$(stat -c '%a' "$1") || return 1
    fi
    [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 022) == 0 ))
}

edit_profile() {
    local file=$1 dir original updated before after temp
    dir=${file%/*}
    if [[ -L $file || ( -e $file && ! -f $file ) ]]; then
        warn "Skipped startup file $file because it is not a regular file."
        return
    fi
    if $uninstall && [[ ! -f $file ]]; then return; fi
    if ! safe_profile_path "$dir" || { [[ -f $file ]] && ! safe_profile_path "$file"; }; then
        warn "Skipped startup file $file because its ownership or permissions are unsafe."
        return
    fi
    original=
    if [[ -f $file ]]; then
        if ! LC_ALL=C tr -d '\000' < "$file" | cmp -s -- "$file" -; then
            warn "Skipped non-text startup file $file."
            return
        fi
        # Preserve all trailing newlines so append/removal round-trips the file.
        original=$(cat -- "$file" && printf '\001') || return
        original=${original%$'\001'}
    fi
    if $uninstall; then
        if [[ $original == *"$block"* ]]; then
            before=${original%%"$block"*}
            after=${original#*"$block"}
        elif [[ $original == "${block:1}"* ]]; then
            before=
            after=${original#"${block:1}"}
        else
            if [[ $original == *"$begin"* ]]; then warn "Kept an edited KODA BOM Kit PATH block in $file."; fi
            return
        fi
        if [[ -n $before && -n $after && $before != *$'\n' ]]; then before=$before$'\n'; fi
        updated=$before$after
    else
        if [[ $original == *"$begin"* ]]; then
            if [[ $original != *"${block:1}"* ]]; then warn "Kept an edited KODA BOM Kit PATH block in $file."; fi
            return
        fi
        updated=$original$block
    fi
    temp=$(mktemp "$dir/.koda-bom-path.XXXXXXXX") || return
    if [[ -f $file ]]; then
        if cp -p -- "$file" "$temp" && printf '%s' "$updated" > "$temp" &&
            safe_profile_path "$file" && cmp -s -- "$file" <(printf '%s' "$original") &&
            mv -f -- "$temp" "$file"; then return; fi
    elif printf '%s' "$updated" > "$temp" && [[ ! -e $file && ! -L $file ]] && ln -- "$temp" "$file"; then
        rm -- "$temp"
        return
    fi
    rm -f -- "$temp"
    warn "Could not update $file safely."
}

edit_profiles() {
    local login_profile zsh_directory
    [[ ${HOME-} == /* ]] || return 0
    if [[ -e $HOME/.bash_profile || -L $HOME/.bash_profile ]]; then
        login_profile=$HOME/.bash_profile
    elif [[ -e $HOME/.bash_login || -L $HOME/.bash_login ]]; then
        login_profile=$HOME/.bash_login
    else
        login_profile=$HOME/.profile
    fi
    if $uninstall; then
        # A different login profile may have appeared since installation.
        edit_profile "$HOME/.bash_profile"
        edit_profile "$HOME/.bash_login"
        edit_profile "$HOME/.profile"
    else
        edit_profile "$login_profile"
    fi
    edit_profile "$HOME/.bashrc"
    zsh_directory=${ZDOTDIR:-$HOME}
    if [[ $zsh_directory == /* && -d $zsh_directory ]]; then
        edit_profile "$zsh_directory/.zprofile"
        edit_profile "$zsh_directory/.zshrc"
    fi
}

regular_or_missing() {
    [[ ! -L $1 && ( ! -e $1 || ( -f $1 && -O $1 ) ) ]] ||
        fail "Expected an owned regular file or unused path at $1"
}

for file in "$target" "$binary" "$activation" "$deactivation" "$receipt"; do
    regular_or_missing "$file"
done
for dir in "$bin_dir" "${private%/*}" "$private"; do
    [[ ! -L $dir && ( ! -e $dir || -d $dir ) ]] || fail "Expected a directory or unused path at $dir"
done
owned=
if [[ -d $private ]]; then
    [[ -f $receipt ]] && safe_profile_path "$private" ||
        fail "Cannot identify a KODA BOM Kit installation at $private"
    recorded=$(cat -- "$receipt")
    owned=${recorded##* }
    [[ $owned =~ ^[0-9a-f]{64}$ && $recorded == "KODA-BOM-Kit 1 $platform $owned" ]] ||
        fail "Invalid KODA BOM Kit installation receipt at $receipt"
fi
if [[ -f $activation ]] && { ! safe_profile_path "$activation" || ! cmp -s -- "$activation" <(render_activation); }; then
    fail "Refusing to replace a modified activation file at $activation"
fi
if [[ -f $deactivation ]] && { ! safe_profile_path "$deactivation" || ! cmp -s -- "$deactivation" <(render_deactivation); }; then
    fail "Refusing to replace a modified deactivation file at $deactivation"
fi

# A valid receipt identifies the downloaded binary. Also recognize the original
# standalone v0.2.0 executables so they can migrate to the new layout.
installed=
if [[ -f $target ]]; then
    installed=$(digest "$target")
    if [[ $installed != "$legacy" && ( $platform != linux || $installed != "$owned" ) ]] &&
        { [[ $platform != darwin || -z $owned ]] || ! cmp -s -- "$target" <(render_wrapper); }; then
        fail "Refusing to change an unmanaged executable at $target"
    fi
fi
if [[ $platform == darwin && -f $binary ]]; then
    [[ -n $owned && $(digest "$binary") == "$owned" ]] ||
        fail "Refusing to change an unmanaged executable at $binary"
fi

if $uninstall; then
    edit_profiles
    rm -f -- "$target" "$binary" "$activation" "$deactivation" "$receipt"
    if [[ -d $private ]]; then rmdir -- "$private" 2>/dev/null || true; fi
    printf 'Removal completed for %s\n' "$prefix"
    printf '%s\n' 'Open a new shell to reload PATH if this session still lists the installed directory.'
    exit 0
fi

if [[ -e $target && $replace == false ]]; then
    fail "An executable exists at $target. Use --replace to update it."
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

url=$repository/releases/download/$tag/$asset
mkdir -p -- "$bin_dir"
stage=$(mktemp -d "$bin_dir/.koda-bom-install.XXXXXXXX")
private_stage=
cleanup() {
    rm -f -- "$stage/binary" "$stage/checksum" "$stage/wrapper"
    rmdir -- "$stage"
    if [[ -n $private_stage ]]; then
        rm -f -- "$private_stage/koda-bom" "$private_stage/path.sh" "$private_stage/unpath.sh" "$private_stage/installation"
        rmdir -- "$private_stage"
    fi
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
[[ $(digest "$stage/binary") == "$expected" ]] || fail 'SHA-256 checksum mismatch'
chmod 0755 "$stage/binary"

mkdir -p -- "${private%/*}"
private_stage=$(mktemp -d "${private%/*}/.koda-bom-install.XXXXXXXX")
render_activation > "$private_stage/path.sh"
render_deactivation > "$private_stage/unpath.sh"
printf 'KODA-BOM-Kit 1 %s %s\n' "$platform" "$expected" > "$private_stage/installation"
staged_target=$stage/binary
if [[ $platform == darwin ]]; then
    cp -p -- "$stage/binary" "$private_stage/koda-bom"
    render_wrapper > "$stage/wrapper"
    chmod 0755 "$stage/wrapper"
    staged_target=$stage/wrapper
fi
regular_or_missing "$target"
if [[ -f $target ]]; then
    [[ -n $installed && $(digest "$target") == "$installed" ]] || fail "Executable changed at $target"
fi
if [[ -z $owned ]]; then
    mkdir -- "$private" || fail "Could not create the installation directory at $private"
fi
safe_profile_path "$private" || fail "Unsafe installation directory at $private"
for file in "$binary" "$activation" "$deactivation" "$receipt"; do regular_or_missing "$file"; done
if [[ $platform == darwin ]]; then mv -f -- "$private_stage/koda-bom" "$binary"; fi
mv -f -- "$private_stage/path.sh" "$private_stage/unpath.sh" "$private_stage/installation" "$private"
regular_or_missing "$target"
if $replace; then
    mv -f -- "$staged_target" "$target"
else
    # A same-directory link installs atomically and fails if a file appeared.
    ln -- "$staged_target" "$target"
fi

edit_profiles
printf 'Installed %s at %s\n' "$tag" "$target"
printf '%s\n' 'Run koda-bom in a new Bash or Zsh session.'
printf 'To use this shell now run . %s\n' "$activation_word"
