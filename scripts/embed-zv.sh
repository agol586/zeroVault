#!/bin/sh
set -eu
[ "$PLATFORM_NAME" = macosx ] || exit 0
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
    GOOS=darwin GOARCH="$goarch" CGO_ENABLED=1 CC="/usr/bin/clang -arch $arch" go build -trimpath -buildvcs=false -o "$out" .
    set -- "$@" "$out"
done
/usr/bin/lipo -create "$@" -output "$dir/zv"
/usr/bin/codesign --force --options runtime --sign "${EXPANDED_CODE_SIGN_IDENTITY:--}" "$dir/zv"
