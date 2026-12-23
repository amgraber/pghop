#!/usr/bin/env bash
# Builds release archives into dist/. Usage: ./build.sh v0.1.0
set -euo pipefail
v=${1:?version, such as v0.1.0}
rm -rf dist && mkdir dist
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${t%/*} arch=${t#*/} bin=pghop
  [ "$os" = windows ] && bin=pghop.exe
  tmp=$(mktemp -d)
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$v" -o "$tmp/$bin" ./cmd/pghop
  cp LICENSE README.md "$tmp/"
  tar -czf "dist/pghop_${v}_${os}_${arch}.tar.gz" -C "$tmp" "$bin" LICENSE README.md
  rm -rf "$tmp"
done
cd dist
if command -v sha256sum >/dev/null; then sha256sum -- *.tar.gz; else shasum -a 256 -- *.tar.gz; fi > checksums.txt
