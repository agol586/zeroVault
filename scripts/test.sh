#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
case "$#:${1:-}" in
    0:) full=no ;;
    1:--full) full=yes ;;
    *) echo "Usage: $0 [--full]" >&2; exit 2 ;;
esac

if [ "$full" = yes ]; then
    # These checks otherwise skip silently on an unconfigured machine.
    [ "$(sw_vers -productVersion | cut -d. -f1)" -ge 26 ] || {
        echo "Full regression requires macOS 26 or later for ML-DSA and ML-KEM." >&2; exit 2
    }
    ZV_NODE=${ZV_NODE:-$(command -v node || true)}
    export ZV_NODE
    require_tool() {
        case "$2" in /*) if [ -f "$2" ] && [ -x "$2" ]; then return; fi ;; esac
        echo "Check $1. Expected an absolute executable path, got '$2'." >&2
        exit 2
    }
    require_tool ZV_NODE "$ZV_NODE"
    for tool in ssh ssh-keygen sshd sshd-session sshd-auth; do
        require_tool ZV_OPENSSH_DIR "${ZV_OPENSSH_DIR:-}/$tool"
    done
fi

python3 -B scripts/check-audit.py
python3 -B scripts/prepare-dependencies.py
sh scripts/test-wallet-sanitizers.sh
swift test -c release --package-path Core
swift test --package-path macOS
(cd CLI && go test -count=1 ./... && go vet ./...)

[ "$full" = yes ] || exit 0
(cd CLI && go test -race -count=1 ./...)
swift test -c release --package-path macOS
python3 -B scripts/test-signing.py
python3 -B scripts/test-release-macos.py
python3 scripts/test-signed-access.py

build_app() {
    platform=$1
    config=$2
    destination="generic/platform=$platform"
    if [ "$platform:$config" = macOS:Debug ]; then destination="platform=macOS,arch=$(uname -m)"; fi
    shift 2
    xcodebuild -quiet -project macOS/ZeroVault.xcodeproj -scheme ZeroVault -configuration "$config" \
        -destination "$destination" -derivedDataPath "build/split-$platform-$config" "$@" build
    echo "PASS $platform $config build"
}

for platform in macOS iOS; do
    suffix=
    if [ "$platform" = iOS ]; then suffix=-iphoneos; fi
    debug="build/split-$platform-Debug/Build/Products/Debug$suffix/ZeroVault Dev.app"
    release="build/split-$platform-Release/Build/Products/Release$suffix/ZeroVault.app"
    build_app "$platform" Debug
    scripts/verify_signing.py "$debug" Y9L4G2WAGN
    build_app "$platform" Release CODE_SIGNING_ALLOWED=NO
    scripts/verify_signing.py "$release" Y9L4G2WAGN --bundle agol586.zerovault --metadata-only
    xcrun swift scripts/test-localization.swift "$debug" "$release"
    if [ "$platform" = macOS ]; then
        python3 -B scripts/verify-bundled-cli.py "$debug"
        scripts/verify-macos-release.sh "$release" --unsigned
        python3 scripts/test-signed-access.py --bundled "$debug" agol586.zerovault.dev
        python3 scripts/test-signed-access.py --bundled "$release" agol586.zerovault
    fi
done
