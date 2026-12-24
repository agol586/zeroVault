#!/bin/sh
set -eu
identity_source="$DERIVED_FILE_DIR/BundledCLIIdentity.swift"
if [ "$PLATFORM_NAME" != macosx ]; then
    printf '%s\n' '// The CLI is bundled on macOS only.' > "$identity_source"
    exit 0
fi
[ "$ARCHS" = arm64 ] || { echo "The macOS build requires arm64" >&2; exit 1; }
dir="$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Helpers"
mkdir -p "$dir"
if [ "$#" -eq 2 ] && [ "$1" = --signed-cli ]; then
    # Only the isolated second pass invokes this mode. Never re-sign this copy.
    [ "$CONFIGURATION" = Release ] && [ "$DEVELOPMENT_TEAM" = Y9L4G2WAGN ] || exit 1
    /usr/bin/codesign --verify --strict --all-architectures \
        '-R=anchor apple generic and identifier "zv" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Y9L4G2WAGN"' "$2"
    /usr/bin/ditto "$2" "$dir/zv"
elif [ "$#" -eq 0 ]; then
    export PATH="/usr/local/go/bin:/opt/homebrew/bin:$PATH"
    export GOCACHE="$DERIVED_FILE_DIR/go-cache"
    export GOPROXY=off
    cd "$SRCROOT/../CLI"
    GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 CC="/usr/bin/clang -arch arm64" \
        go build -trimpath -buildvcs=false -ldflags "-X main.hostBundleIdentifier=$PRODUCT_BUNDLE_IDENTIFIER -X main.hostVersion=${MARKETING_VERSION:?}" -o "$dir/zv" .
    /usr/bin/codesign --force --options runtime --sign "${EXPANDED_CODE_SIGN_IDENTITY:--}" "$dir/zv"
else
    echo "Unexpected CLI embedding arguments" >&2
    exit 2
fi

# Pin the signed helper identity in the host binary.
[ "$(/usr/bin/lipo -archs "$dir/zv")" = arm64 ] || { echo "Expected an arm64-only zv" >&2; exit 1; }
signature=$(/usr/bin/codesign --display --verbose=4 "$dir/zv" 2>&1)
cdhash=$(printf '%s\n' "$signature" | /usr/bin/sed -n 's/^CDHash=//p')
if ! printf '%s\n' "$cdhash" | /usr/bin/grep -Eq '^[0-9a-f]{40}$'; then
    echo "Unable to determine the signed zv identity" >&2
    exit 1
fi
printf 'enum BundledCLIIdentity { static let cdHashes: Set<String> = ["%s"] }\n' "$cdhash" > "$identity_source"
