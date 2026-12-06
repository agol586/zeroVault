#!/bin/sh
# Install the pinned OpenSSH extraction of libcrux for the Apple C target.
set -eu

core=$(cd "$(dirname "$0")/../Core" && pwd)
release=10.6p1
sha256=4e5d912e00ac0f585f29d7735fc547d0b7d2ceb134129c1074d3bc4892f79290
cache="$HOME/Library/Caches/ZeroVault/openssh-$release/$sha256"
header="$cache/libcrux_internal.h"
link="$core/.external/openssh-$release"
url="https://raw.githubusercontent.com/openssh/openssh-portable/V_10_6_P1/libcrux_internal.h"

matches_pin() {
    [ -f "$1" ] && [ "$(shasum -a 256 < "$1")" = "$sha256  -" ]
}

if ! matches_pin "$header"; then
    mkdir -p "$cache"
    tmp=$(mktemp "$cache/download.XXXXXXXX")
    trap 'rm -f "$tmp"' EXIT
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 90 --retry 2 -o "$tmp" "$url"
    if ! matches_pin "$tmp"; then
        echo "libcrux header did not match the SHA-256 pin for OpenSSH $release" >&2
        exit 1
    fi
    mv -f "$tmp" "$header"
fi

mkdir -p "$core/.external"
if [ -e "$link" ] && [ ! -L "$link" ]; then
    echo "Expected a dependency link at $link" >&2
    exit 1
fi
if [ "$(readlink "$link" || true)" != "$cache" ]; then
    # -h keeps an existing symlink to a directory from being followed (macOS).
    ln -sfh "$cache" "$link"
fi
