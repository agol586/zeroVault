#!/bin/sh
set -eu
identity_source="$DERIVED_FILE_DIR/BundledCLIIdentity.swift"
if [ "$PLATFORM_NAME" != macosx ]; then
    printf '%s\n' '// The CLI is bundled on macOS only.' > "$identity_source"
    exit 0
fi
export PATH="/usr/local/go/bin:/opt/homebrew/bin:$PATH"
export GOCACHE="$DERIVED_FILE_DIR/go-cache"
export GOPROXY=off
cd "$SRCROOT/../CLI"
dir="$TARGET_BUILD_DIR/$CONTENTS_FOLDER_PATH/Helpers"
mkdir -p "$dir"
set --
for arch in $ARCHS; do
    case "$arch" in arm64) goarch=arm64;; x86_64) goarch=amd64;; *) exit 1;; esac
    out="$DERIVED_FILE_DIR/zv-$arch"
    GOOS=darwin GOARCH="$goarch" CGO_ENABLED=1 CC="/usr/bin/clang -arch $arch" \
        go build -trimpath -buildvcs=false -ldflags "-X main.hostBundleIdentifier=$PRODUCT_BUNDLE_IDENTIFIER -X main.hostVersion=${MARKETING_VERSION:?}" -o "$out" .
    set -- "$@" "$out"
done
/usr/bin/lipo -create "$@" -output "$dir/zv"
/usr/bin/codesign --force --options runtime --sign "${EXPANDED_CODE_SIGN_IDENTITY:--}" "$dir/zv"

# Bake the signed slices into the host binary so replacing the on-disk helper cannot change what the host trusts.
identities=""
for arch in $ARCHS; do
    signature=$(/usr/bin/codesign --display --verbose=4 --arch "$arch" "$dir/zv" 2>&1)
    cdhash=$(printf '%s\n' "$signature" | /usr/bin/sed -n 's/^CDHash=//p')
    if ! printf '%s\n' "$cdhash" | /usr/bin/grep -Eq '^[0-9a-f]{40}$'; then
        printf '%s\n' "Unable to determine the signed zv identity for $arch" >&2
        exit 1
    fi
    identities="$identities\"$cdhash\", "
done
printf 'enum BundledCLIIdentity { static let cdHashes: Set<String> = [%s] }\n' "$identities" > "$identity_source"
