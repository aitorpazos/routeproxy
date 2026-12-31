#!/usr/bin/env bash
set -euo pipefail
case ${1:-} in
  arm64)
    target=aarch64-unknown-linux-gnu
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
    export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
    ;;
  armv7)
    target=armv7-unknown-linux-gnueabihf
    export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
    export CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc
    ;;
  *) echo 'usage: bash packaging/linux-arm/build.sh arm64|armv7' >&2; exit 2 ;;
esac
cargo +1.96.0 build --locked --release -j5 -p routeproxy --target "$target"
mkdir -p dist
archive="dist/RouteProxy-linux-$1.tar.gz"
tar czf "$archive" examples packaging/systemd README.md WIREGUARD-NOTICES.txt docs/wireguard.md \
  -C "${CARGO_TARGET_DIR:-target}/$target/release" routeproxy
bash packaging/linux-arm/test.sh "$1"
stat -c '%n: %s bytes' "$archive" "${CARGO_TARGET_DIR:-target}/$target/release/routeproxy"
