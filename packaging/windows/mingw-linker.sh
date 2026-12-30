#!/bin/sh
set -eu

# Iroh 1.7.0 emits a Rust rlib and a cdylib. RouteProxy uses only the rlib.
# Suppress GNU ld's implicit DLL auto-exports for that companion cdylib:
# otherwise tens of thousands of Rust symbols overflow the PE ordinal table.
for arg in "$@"; do
    case "$arg" in
        */deps/iroh-*.dll)
            exec x86_64-w64-mingw32-gcc "$@" -Wl,--exclude-all-symbols
            ;;
    esac
done
exec x86_64-w64-mingw32-gcc "$@"
