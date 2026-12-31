<img src="../art/routeproxy.svg" alt="" width="80" height="80">

# RouteProxy on Android

This application uses the same Rust engine as the CLI. RouteProxy does not run a separate executable. Android 11 (API 30) or newer; build arm64-v8a and x86_64 APKs and a universal APK containing both libraries. The app does not act as a peer exit.

## WireGuard

Choose **Import WireGuard .conf**, select a single-peer profile, and supply a new exit name plus a domain suffix or destination CIDRs. Validate and add, repeat for each tunnel, then save and start. **Explicit proxy** leaves Android’s VPN slot alone; **Device VPN** uses one slot and can still use multiple WireGuard exits. Prefer virtual DNS for overlapping networks. [Examples, supported fields and key storage](../docs/wireguard.md).

## Use the app

- **Explicit proxy:** import or edit a TOML profile and start. Configure a client to use the displayed HTTP, PAC or hostname-preserving SOCKS5 address. The DNS listener is separate; a browser proxy does not install system DNS. Other apps are unaffected. `127.0.0.1` and `::1` are same-device, not app-private: untrusted local apps can use unauthenticated listeners, and `[auth]` protects SOCKS/HTTP only, not DNS/PAC. Avoid privileged routes on a shared or untrusted phone.
- **Device VPN:** grant Android VPN consent, then test from a *different* app. Both address families use TUN; the RouteProxy UID itself is excluded so all native proxy, bootstrap, resolver and Iroh sockets follow the underlying network, not the TUN. There is no `allowBypass` or other app exclusion. Only TCP and DNS to the virtual resolver are supported. Other UDP (including QUIC), ICMP and non-virtual plain DNS/DoT are not forwarded and may time out. DoH remains ordinary TCP traffic subject to IP policy; it is not decoded. Do not promise support for work profiles/lockdown; Always-on is disabled. User stop, revocation or OS process termination does not provide a system kill switch.
- **Virtual DNS addresses:** the VPN sends each question through the engine before returning a result. Positive A/AAAA answers get per-question virtual addresses so two hostnames at the same origin IP keep separate policies. An IPv4/IPv6 range is reserved; a missing/expired virtual IP is rejected, never tried directly. Mapping validity follows a capped DNS TTL (up to 60 s plus delivery grace); addresses are not reassigned to another hostname after a process restart. The finite IPv4 pool is intentionally exhausted rather than recycled, and only its high-water mark persists, not query names. Negative answers and ordinary non-address records pass through. Positive HTTPS/SVCB answers are suppressed in virtual mode to avoid address hints and alternate targets; DNSSEC-positive answers requiring rewriting return SERVFAIL. Use real answers for such applications.
- **Real DNS answers:** original wire answers are returned (UDP is bounded with truncation for TCP retry). TCP connects using literal IP policy, so configure explicit CIDR rules or an appropriate `unknown_ip`. The default `unknown_ip = "deny"` blocks unattributed connections. Do not assign the two reserved virtual address ranges to real destinations.
- **DNS configuration:** disable strict Android Private DNS and application secure DNS when testing hostname-based VPN policy. For a `kind = "direct"`, `dns = "system"` exit, Android supplies the current underlying network's advertised numeric DNS server for ordinary DNS wire exchanges. Strict Private DNS is not downgraded. If Android cannot supply a usable resolver, use an approved explicit `tcp://`, `udp://` or HTTPS DNS endpoint in the profile; VPN mode rejects unresolved `system` configuration. No hardcoded public resolver is used. Network handover restarts the engine because the frozen shared API exposes no in-place notification hook; existing connections may be interrupted. TUN remains in place and new DNS/stream requests cannot run through a missing listener.
- **Profiles and pairing:** Validate and Route preview are offline. HTTPS PAC feeds are validated and downloaded by the engine only when starting/applying; local PAC fixture paths are not accepted on Android. Save persists in private, excluded-from-backup storage. Apply reloads atomically and preserves existing connections; stop before changing listeners, `[peer]`, or VPN authentication. Use **My peer ID** to exchange the full public ID out of band and have the exit operator allowlist it. **Pair an exit** inserts the Iroh exit and suffix rule; add the known numeric socket in `[peer.direct]`, or an approved relay in `[peer]` as described in `crates/peer/README.md`. Do not enable public discovery unless specifically approved. No peer key is exported.

## Coordinator: reproducible build in an approved guest

These are instructions for later execution, not evidence that an APK was built. Work from a complete, integrated source snapshot under a fresh guest directory. Do not sync `.git`, any local user profile or identity directory, SDK credentials, or signing material with the source archive. Budget approximately 4 vCPU, 8 GiB RAM and 20 GiB build scratch for a cold cross-build; run an emulator on an authorized KVM-capable host or use owned hardware, not an ordinary container with no `/dev/kvm`.

Pre-provision permitted tools and caches through the approved platform: JDK 17, Gradle 8.9, Android SDK Platform 35, Build Tools 35.0.0, NDK 28.2.13676358, Rust from the integrated workspace toolchain (with `aarch64-linux-android` and `x86_64-linux-android`), cargo-ndk, Python 3, and the locked Cargo plus Gradle dependency caches. Use an SDK whose license has already been accepted by an authorized human. Lock the integrated Cargo workspace with the Android dependencies included; do not generate or update it in the build script. The script runs offline, does not install anything, and does not create signing keys. The packet adapter is registry-pinned `ipstack` 1.0.0; the build checks its locked package's license for permissive compatibility and copies its upstream notices into the APK. The complete app still needs a dependency/license review before distribution.

```sh
export ANDROID_HOME=/absolute/path/to/approved-sdk
bash android/build-apk.sh release
# Expected outputs in android/app/build/outputs/apk/release/: arm64-v8a, x86_64 and universal unsigned APKs.
```

Release APKs are unsigned by design. Confirm `lib/arm64-v8a/librouteproxy_android.so` and `lib/x86_64/librouteproxy_android.so` in the matching split and both in the universal APK. Confirm generated `assets/third-party/ipstack-1.0.0/` notices and ZIP/ELF 16 KiB alignment (SDK `zipalign -c -P 16 -v 4` and NDK `llvm-readelf -lW`, respectively). Record artifact checksums. Sign only in the approved release signing service, outside this script, and verify the resulting APK signature before the physical-device release test.

For debug/instrumentation, use a previously provisioned disposable Android-standard debug keystore on an authorized test host, never a private release key. `test` runs connected instrumentation, installing debug/test APKs on the connected test devices. Attach only the intended test targets.

```sh
export ROUTEPROXY_DEBUG_KEYSTORE=/absolute/path/to/existing-approved-debug.keystore
bash android/build-apk.sh test
```

`NativeContractTest` exercises validation, profile rejection, live SOCKS5 data, bad reload rollback, persisted public identity and listener rebinding. `VpnPacketTest` injects IPv4 DNS packets over a datagram descriptor, checks that the engine contacts only the configured fixture resolver, verifies real answers, distinct virtual addresses for a shared upstream IP and NXDOMAIN. It does not activate `VpnService`, verify Linux routing, or prove no leakage from other apps. Rust mapping tests are Android-target tests; the workspace host build does not compile Android JNI. Run the Android cross-build first, rather than treating host Cargo success as an APK result.

## Physical device acceptance gates (still required)

1. On a stock arm64 device, select explicit proxy and reach a private-only test origin through a compatible host exit from a browser using HTTP CONNECT. Query A and TXT using the DNS listener. Verify authorized peer identity, remote destination and resolver counters, then take the exit down and verify proxy failure/SERVFAIL with zero local target DNS/target dial attempts. Confirm rejected unpaired clients and an occupied listener port. Check second-app access and document loopback limitations.
2. Repeat in VPN mode with consent, a second app and no explicit proxy configuration. Use two names sharing one real address with different routes; confirm both IPv4 and IPv6 hostname attribution, and test DNS/TCP retry, stale/real IP denial, Private DNS, app-owned DoH, HTTPS hints, QUIC/UDP denial and no direct egress observable in capture. Then select real-answer mode and verify explicit CIDR policy with wire answers intact.
3. Exercise screen-off, Wi-Fi-to-cellular and reverse handover, forced relay, user stop, OS consent revocation, re-entry and repeated start/stop. Check clean network restoration and retain a signed release trace separately from debug instrumentation results.
