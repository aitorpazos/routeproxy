#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
root=$PWD
: "${ANDROID_HOME:?Set ANDROID_HOME to a provisioned Android SDK}"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
[[ -f "$ANDROID_NDK_HOME/source.properties" && -f "$ANDROID_HOME/platforms/android-35/android.jar" && -d "$ANDROID_HOME/build-tools/35.0.0" ]] || {
  printf '%s\n' 'Required SDK/NDK are not provisioned; see android/README.md.' >&2; exit 1;
}
[[ -f Cargo.lock ]] || { printf '%s\n' 'Coordinator must prepare the integrated Cargo.lock first.' >&2; exit 1; }
command -v gradle >/dev/null
[[ $(gradle --version | awk '$1 == "Gradle" { print $2; exit }') == 8.9 ]] || { printf '%s\n' 'Gradle 8.9 is required.' >&2; exit 1; }
cargo ndk --version >/dev/null
command -v python3 >/dev/null
# A provisioned offline Gradle cache is required, including AGP's SDK tools. No
# sdkmanager, license acceptance, Rust target installation, or signing here.
case "${1:-release}" in
  release) tasks=(:app:assembleRelease) ;;
  debug|test)
    [[ -n "${ROUTEPROXY_DEBUG_KEYSTORE:-}" && -f "$ROUTEPROXY_DEBUG_KEYSTORE" ]] || {
      printf '%s\n' 'Provide an existing approved debug keystore; this script does not create one.' >&2; exit 1;
    }
    key_dir=$(cd "$(dirname "$ROUTEPROXY_DEBUG_KEYSTORE")" && pwd -P)
    ROUTEPROXY_DEBUG_KEYSTORE="$key_dir/$(basename "$ROUTEPROXY_DEBUG_KEYSTORE")"
    export ROUTEPROXY_DEBUG_KEYSTORE
    tasks=(:app:assembleDebug)
    if [[ $1 == test ]]; then tasks+=(:app:connectedDebugAndroidTest); fi ;;
  *) printf '%s\n' 'Usage: bash android/build-apk.sh [release|debug|test]' >&2; exit 2 ;;
esac
cargo metadata --locked --offline --format-version 1 --filter-platform aarch64-linux-android \
  | python3 android/collect-tun-notices.py "$root/android/app/build/generated/routeproxy/assets"
cp WIREGUARD-NOTICES.txt "$root/android/app/build/generated/routeproxy/assets/third-party/"
# r28 defaults to 16 KiB ELF alignment; provision both Rust targets beforehand.
cargo ndk --platform 30 -t arm64-v8a -t x86_64 -o "$root/android/app/build/generated/routeproxy/jniLibs" \
  build --locked --offline --release -p android-ffi
cd android
gradle_args=(--offline --no-daemon)
if [[ ${ROUTEPROXY_FETCH_GRADLE:-0} == 1 ]]; then gradle_args=(--no-daemon); fi
gradle "${gradle_args[@]}" "${tasks[@]}"
