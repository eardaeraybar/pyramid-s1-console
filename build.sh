#!/bin/sh
# Builds for Windows, macOS and Linux (x64 + arm64) into dist/.
set -e
cd "$(dirname "$0")"
go vet ./...
go test ./...
mkdir -p dist
# Built next to the old file and moved over it, so a running copy is not overwritten in place.
build() { # GOOS GOARCH file
  GOOS=$1 GOARCH=$2 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "dist/.$3.new" . && mv -f "dist/.$3.new" "dist/$3"
}
build windows amd64 pyramid.exe
build windows arm64 pyramid-arm64.exe
build darwin arm64 pyramid-mac
build darwin amd64 pyramid-mac-intel
build linux amd64 pyramid-linux
build linux arm64 pyramid-linux-arm64
cp config.example.json LICENSE NOTICE THIRD_PARTY_NOTICES.txt dist/
ls -lh dist
