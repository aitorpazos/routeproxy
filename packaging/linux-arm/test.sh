#!/usr/bin/env bash
# Run from the repository root against the actual release tarball.
set -euo pipefail
case ${1:-} in
  arm64) runner=(qemu-aarch64 -L /usr/aarch64-linux-gnu) ;;
  armv7) runner=(qemu-arm -L /usr/arm-linux-gnueabihf) ;;
  *) echo 'usage: bash packaging/linux-arm/test.sh arm64|armv7' >&2; exit 2 ;;
esac
archive="dist/RouteProxy-linux-$1.tar.gz"
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
tar -xzf "$archive" -C "$work"
for path in examples packaging/systemd README.md WIREGUARD-NOTICES.txt docs/wireguard.md; do
  diff -r "$path" "$work/$path"
done
cd "$work"
test -x routeproxy
file routeproxy
if [[ $1 == armv7 ]]; then
  arm-linux-gnueabihf-readelf -h routeproxy | grep -F 'hard-float ABI'
fi
run() { "${runner[@]}" ./routeproxy "$@"; }
run --version
run check -c examples/routeproxy.toml
run explain a.printer.test -c examples/routeproxy.toml | grep -F 'browser=DIRECT'
run pac export -c examples/routeproxy.toml | grep -F FindProxyForURL
