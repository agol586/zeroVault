#!/bin/sh
# Check a build, a signed archive, or the exported Developer ID app.
set -eu
phase=distribution
if [ "$#" -eq 3 ] && [ "$3" = --before-notarization ]; then
    phase=signing
elif [ "$#" -ne 2 ]; then
    echo "Usage: $0 /path/to/ZeroVault.app APPLE_TEAM_ID|--local|--unsigned [--before-notarization]" >&2
    exit 2
fi
app=$1
team=$2
case "$team:$phase" in --*:signing) echo "Expected a team ID for signing checks" >&2; exit 2 ;; esac
if [ "$team" != --local ] && [ "$team" != --unsigned ]; then
    case "$team" in
        ''|*[!A-Z0-9]*) echo "Expected an Apple Team ID" >&2; exit 2 ;;
    esac
    [ "${#team}" -eq 10 ] || { echo "Expected a ten-character Team ID" >&2; exit 2; }
fi

provider="$app/Contents/PlugIns/ZeroVaultCredentials.appex"
helper="$app/Contents/Helpers/zv"
python3 -B "$(dirname "$0")/verify-bundled-cli.py" "$app" --universal
if [ "$team" = --unsigned ]; then
    echo "Universal binaries and embedded CLI verified. Host and extension signatures and entitlements NOT checked."
    exit 0
fi
/usr/bin/codesign --verify --all-architectures --deep --strict "$app"
if [ "$team" = --local ]; then
    python3 "$(dirname "$0")/verify_signing.py" "$app" --local
    echo "Local archive signature and sandbox checks passed."
    exit 0
fi
developer_id="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\""
for component in "$app" "$provider" "$helper"; do
    /usr/bin/codesign --verify --all-architectures --strict "-R=$developer_id" "$component"
    for arch in arm64 x86_64; do
        signature=$(/usr/bin/codesign -dv --verbose=4 --arch "$arch" "$component" 2>&1)
        if ! printf '%s\n' "$signature" | grep -Eq '^CodeDirectory .*flags=.*runtime' ||
           ! printf '%s\n' "$signature" | grep -q '^Timestamp='; then
            echo "Missing hardened runtime or secure timestamp: $component ($arch)" >&2
            exit 1
        fi
    done
done
python3 -B "$(dirname "$0")/verify_signing.py" "$app" "$team" --production
if [ "$phase" = distribution ]; then
    xcrun stapler validate "$app"
    /usr/bin/syspolicy_check distribution "$app"
    /usr/sbin/spctl --assess --type execute --verbose=4 "$app"
fi
