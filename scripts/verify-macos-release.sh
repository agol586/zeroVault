#!/bin/sh
# Check a local archive, or verify the exported Developer ID app for distribution.
set -eu
if [ "$#" -ne 2 ]; then
    echo "Usage: $0 /path/to/ZeroVault.app APPLE_TEAM_ID|--local" >&2
    exit 2
fi
app=$1
team=$2
if [ "$team" != --local ]; then
    case "$team" in
        ''|*[!A-Z0-9]*) echo "Expected an Apple Team ID" >&2; exit 2 ;;
    esac
    [ "${#team}" -eq 10 ] || { echo "Expected a ten-character Team ID" >&2; exit 2; }
fi

provider="$app/Contents/PlugIns/ZeroVaultCredentials.appex"
helper="$app/Contents/Helpers/zv"
for component in "$app" "$provider" "$helper"; do
    if [ ! -e "$component" ]; then
        echo "Missing release component: $component" >&2
        exit 1
    fi
done
for executable in "$app/Contents/MacOS/ZeroVault" "$provider/Contents/MacOS/ZeroVaultCredentials" "$helper"; do
    for arch in arm64 x86_64; do
        if ! /usr/bin/lipo "$executable" -verify_arch "$arch"; then
            echo "Missing $arch in $executable" >&2
            exit 1
        fi
    done
done
/usr/bin/codesign --verify --all-architectures --deep --strict "$app"
for component in "$app" "$provider"; do
    /usr/bin/codesign --verify --all-architectures --strict '-R=entitlement["com.apple.security.app-sandbox"] exists and !(entitlement["com.apple.security.get-task-allow"] exists)' "$component"
done
if [ "$team" = --local ]; then
    echo "Local archive signature and sandbox checks passed."
    exit 0
fi
developer_id="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\""
for component in "$app" "$provider" "$helper"; do
    /usr/bin/codesign --verify --all-architectures --strict "-R=$developer_id" "$component"
done
/usr/bin/syspolicy_check distribution "$app"
