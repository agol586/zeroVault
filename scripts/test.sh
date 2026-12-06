#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
./scripts/prepare-libcrux.sh
swift test -c release --package-path Core
swift test --package-path macOS
cd CLI
go test -count=1 ./...
