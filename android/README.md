<img src="../art/routeproxy.svg" alt="" width="80" height="80">

# RouteProxy on Android

This application uses the same Rust engine as the CLI. RouteProxy does not run a separate executable. Android 11 (API 30) or newer; build arm64-v8a and x86_64 APKs and a universal APK containing both libraries. The app does not act as a peer exit.

## Guided setup

Open **Guided setup → Choose a provider**. Pick a service, follow its instructions, then name the exit and select the traffic. Use **Review route** to check the destination against the local policy and **Add to editor** to append it. The review does not display keys, overwrite the saved profile or start a connection. Rules are ordered: choose a different destination or adjust earlier rules if the preview reports a conflict. For profiles with required remote PAC feeds, use the advanced editor instead of an offline preview. Save before leaving the app. Stop first when changing providers or switching modes.

- **Orbot:** enable the local SOCKS5 listener. Check its port, normally 9050, using the handshake button. This checks protocol support, not Tor connectivity. Supply a public domain. Use Explicit proxy and an application that sends destination names. DNS packets use Cloudflare DoH through SOCKS5. For onion services use the dedicated Tor option below. Avoid routing Orbot back into RouteProxy.
- **/e/OS Advanced Privacy:** enable Hide My IP for RouteProxy. The public-sites option uses Android VPN. The separate onion option requires a local SOCKS5 listener. Domain lookups for the selected route use Cloudflare DoH at 1.1.1.1 through that VPN; this is not the system tracker-blocking resolver. The OS may also send other app traffic over the VPN.
- **Tailscale and ZeroTier:** connect the corresponding app and include RouteProxy in its VPN. Enter a remote device IP or the base CIDR of an authorized subnet. Use TCP by numeric IP, not MagicDNS. The wizard does not enroll the device or convert these providers into standalone WireGuard profiles.
- **Mullvad, Proton VPN, IVPN and Other WireGuard:** generate a configuration on the provider site. Extract one .conf from any ZIP, import it, then choose a domain. Choose the separate Import WireGuard action for CIDRs or more complex setups. These tunnels run inside RouteProxy.

The /e/OS public-sites and mesh options require **Explicit proxy**. Only one external provider can be active. Confirm the VPN identity at startup: RouteProxy sees an Android VPN network, not verified provider identity or proof of anonymity. It binds matching TCP connections to that network and stops the session when the VPN disappears or changes. Android-only `android_vpn` exits are not portable CLI rules. Other direct routes remain subject to Android routing, including the active system VPN.

## Domain rules

In **Route preview → Add a domain rule**, enter a domain or pattern and the name of an exit already in the profile. A plain `example.org` matches the domain and its subdomains. `*.example.org` matches `one.example.org` and `a.b.example.org`, but not `example.org`. `?` matches one character. Select **Use regular expression** for a Rust regex such as `^api[0-9]+\.example\.org$`; enter `api12.example.org` as the test hostname. Do not wrap regexes in slashes. Matching uses normalized lower-case names. The new rule goes last. Preview checks one sample, not the entire expression. Check earlier rules if another exit wins. Save and restart or apply the profile.

## Onion services

1. Start Hide My IP in /e/OS Advanced Privacy or start Orbot. Confirm the Tor SOCKS5 port for your installation. The default may be 9050, but it can change and not all /e/OS builds expose it to other apps. Do not point the wizard at RouteProxy’s own listener. If no Tor listener is available, the Android VPN alone cannot do hostname forwarding; use a trusted Tor client that exposes SOCKS5.
2. Open **Guided setup → Choose a provider → /e/OS Advanced Privacy → Tor SOCKS5 · *.onion**. Keep the wildcard, verify the port and use **Check SOCKS5 listener**. A handshake proves SOCKS5, not the server’s identity, Tor connectivity or anonymity. Do not use an untrusted listener.
3. Review the route, add it to the editor, save and start **Explicit proxy**. Use SOCKS5 with remote hostname resolution (`socks5h`) or HTTP CONNECT. Some applications refuse `.onion` independently of proxy settings. Do not start a second device VPN over an existing system VPN.

```toml
[exits.eos_tor]
kind = "tor"
address = "127.0.0.1:9050"
dns = "remote"

[[rules]]
wildcard = "*.onion"
exit = "eos_tor"
```

RouteProxy refuses non-Tor routes for onion names. The DNS listener answers locally with NXDOMAIN, not public DNS. On Android, **Device VPN → Virtual DNS addresses** can map a permitted onion hostname to a temporary address for TCP without external resolution; this requires a separate local Tor listener that is not itself routed back into RouteProxy. Real DNS mode cannot do this. The app does not control independent client DNS. These are routing controls, not a substitute for Tor Browser.

## Trusted exits · Iroh

Iroh provides an encrypted connection between RouteProxy devices. Pick a trusted computer that can reach the services you need. It sees matching DNS requests and destinations and can read unencrypted application traffic; keep using HTTPS. Android is the client, not the exit.

1. Under **Trusted exits · Iroh**, choose **My Iroh ID**. Send only this public ID to the operator. They must authorize the phone, destination networks and ports, and set a working DNS/TCP resolver. See the [operator instructions](../crates/peer/README.md#direct-pairing).
2. Ask the operator for `routeproxy peer-id` from the exit’s service data directory. Verify the full ID independently. Never share `peer.key`.
3. Choose **Pair an exit**, enter the computer’s public ID, its reachable numeric UDP address (for example `192.0.2.15:35410`) and a domain such as `home.test`. Leave the address blank only if a mapping, shared relay or discovery is already configured. The form never enables discovery.
4. Review the full ID, trust and add the route, save, then restart. Preview `git.home.test` and test a known allowed service. An offline preview does not contact the exit. Add further patterns with the generated exit name in **Add a domain rule**. If the route is correct but the service fails, check UDP reachability, both IDs, the exit resolver and its access rules.

## WireGuard

Choose **Import WireGuard .conf**, select a single-peer profile, and supply a new exit name plus a domain suffix or destination CIDRs. Validate and add, repeat for each tunnel, then save and start. **Explicit proxy** leaves Android’s VPN slot alone; **Device VPN** uses one slot and can still use multiple WireGuard exits. Prefer virtual DNS for overlapping networks. [Examples, supported fields and key storage](../docs/wireguard.md).

## Use the app

- **Explicit proxy:** import or edit a TOML profile and start. Configure a client to use the displayed HTTP, PAC or hostname-preserving SOCKS5 address. The DNS listener is separate; a browser proxy does not install system DNS. Other apps are unaffected. `127.0.0.1` and `::1` are same-device, not app-private: untrusted local apps can use unauthenticated listeners, and `[auth]` protects SOCKS/HTTP only, not DNS/PAC. Avoid privileged routes on a shared or untrusted phone.
- **Device VPN:** grant Android VPN consent, then test from a *different* app. Both address families use TUN; the RouteProxy UID itself is excluded so all native proxy, bootstrap, resolver and Iroh sockets follow the underlying network, not the TUN. There is no `allowBypass` or other app exclusion. See [Always-on and IP routing](#always-on-and-ip-routing).
- **Virtual DNS addresses:** the VPN sends each question through the engine before returning a result. Positive A/AAAA answers get per-question virtual addresses so two hostnames at the same origin IP keep separate policies. An IPv4/IPv6 range is reserved; a missing/expired virtual IP is rejected, never tried directly. Mapping validity follows a capped DNS TTL (up to 60 s plus delivery grace); addresses are not reassigned to another hostname after a process restart. The finite IPv4 pool is intentionally exhausted rather than recycled, and only its high-water mark persists, not query names. Negative answers and ordinary non-address records pass through. Positive HTTPS/SVCB answers are suppressed in virtual mode to avoid address hints and alternate targets; DNSSEC-positive answers requiring rewriting return SERVFAIL. Use real answers for such applications.
- **Real DNS answers:** original wire answers are returned (UDP is bounded with truncation for TCP retry). Connections use literal IP policy, so configure explicit CIDR rules or an appropriate `unknown_ip`. The default `unknown_ip = "deny"` blocks unattributed connections. Do not assign the two reserved virtual address ranges to real destinations.
- **DNS configuration:** disable strict Android Private DNS and application secure DNS when testing hostname-based VPN policy. For a `kind = "direct"`, `dns = "system"` exit, Android supplies the current underlying network's advertised numeric DNS server for ordinary DNS wire exchanges. Strict Private DNS is not downgraded. If Android cannot supply a usable resolver, use an approved explicit `tcp://`, `udp://` or HTTPS DNS endpoint in the profile; VPN mode rejects unresolved `system` configuration. No hardcoded public resolver is used. Network handover restarts the engine because the frozen shared API exposes no in-place notification hook; existing connections may be interrupted. TUN remains in place and new DNS/stream requests cannot run through a missing listener.
- **Profiles and pairing:** Validate and Route preview are offline. HTTPS PAC feeds are validated and downloaded by the engine only when starting/applying; local PAC fixture paths are not accepted on Android. Save persists in private, excluded-from-backup storage. Apply reloads atomically and preserves existing connections; stop before changing listeners, `[peer]`, or VPN authentication. Use **My peer ID** to exchange the full public ID out of band and have the exit operator allowlist it. **Pair an exit** inserts the Iroh exit and suffix rule; add the known numeric socket in `[peer.direct]`, or an approved relay in `[peer]` as described in `crates/peer/README.md`. Do not enable public discovery unless specifically approved. No peer key is exported.

## Always-on and IP routing

1. Review the profile, select **Device VPN** and the DNS mode, tap **Start**, then approve Android's prompt. Check a route from another app.
2. Open **Always-on VPN setup → Android VPN settings**, tap the gear next to RouteProxy and enable **Always-on VPN**. Leave **Block connections without VPN** off. Lockdown conflicts with RouteProxy's excluded UID and the service rejects it.
3. Android can start the VPN after reboot and user unlock. Start and Apply in Device VPN update the private, backup-excluded restart profile, including the DNS choice. Save alone and explicit-proxy sessions do not. Protect this copy like the editor profile: it can include tunnel keys. Clear app data to remove both and the peer identity.
4. Disable Always-on in system settings before stopping manually. Always-on is not a kill switch: traffic may leave outside the VPN before startup or after a crash. If the VPN indicator disappears, open RouteProxy, select **Restore saved Device VPN**, review and tap **Start**. Android may defer or skip a sticky restart. A missing or corrupt snapshot never starts a default route.

The selected exit controls each flow. An unsupported datagram or IP protocol is dropped rather than silently sent directly. Use virtual addresses to preserve domain rules; established datagrams keep their route past DNS expiry, but profile changes end them.

- **Direct**: TCP and UDP (including QUIC); ICMPv4/v6 echo where Android permits ping sockets.
- **SOCKS5**: TCP and UDP if the parent implements UDP ASSOCIATE. Tor is stream-only.
- **HTTP CONNECT and current Iroh exits**: TCP streams, not arbitrary UDP or raw IP. DNS is handled separately by the configured resolver.
- **WireGuard**: TCP, UDP, echo and other unfragmented unicast payloads such as GRE, ESP and SCTP, subject to AllowedIPs and tunnel MTU. This is address translation, not transparent IP bridging. No IP fragments, IPv4 options, IPv6 extension chains, AH, DCCP, UDP-Lite or general ICMP errors. Opaque protocols must tolerate address changes; ambiguous simultaneous raw flows to the same tunnel target and protocol are refused.

Use the VPN resolver. Other destinations on ports 53 and 853 are blocked; app-managed DoH is ordinary encrypted traffic and can bypass hostname attribution.

## Release signing

Starting with v0.4.0, use the APKs on the [GitHub Releases page](https://github.com/aitorpazos/routeproxy/releases), not unsigned CI artifacts. The Android package remains `app.routeproxy`. Verify with `apksigner verify --verbose --print-certs RouteProxy-universal.apk`. The expected SHA-256 fingerprint of the **signing certificate** (not the APK checksum) is:

`fdf70ba52134d3fb4eadf2eeb30a237bfbdab338da8732bbc75284047dfc9368`

Earlier previews were signed with discarded keys. Save your profile securely before the one-time uninstall; removing the app also removes its Iroh identity. Re-pair after installing the full release. For v0.4.0 and later, use the same package and ABI, install the newer release over the old one and do not uninstall. If the signer differs unexpectedly, stop and investigate.

The `android-release` environment is limited to version tags. Its `ANDROID_KEYSTORE_B64` and `ANDROID_KEYSTORE_PASSWORD` secrets hold an encrypted PKCS#12 store and its password, alias `routeproxy`. Only the isolated signing step receives those secrets. It runs no project build scripts, checks the certificate fingerprint on each APK, and fails closed if credentials are missing or wrong. Never generate a replacement on a failed build. Recover the original signing identity from the secured backup. Keep the application ID fixed and increment Android versionCode for every release. Restrict permission to push version tags and review workflow changes carefully.

## Coordinator: reproducible build in an approved guest

These are instructions for later execution, not evidence that an APK was built. Work from a complete, integrated source snapshot under a fresh guest directory. Do not sync `.git`, any local user profile or identity directory, SDK credentials, or signing material with the source archive. Budget approximately 4 vCPU, 8 GiB RAM and 20 GiB build scratch for a cold cross-build; run an emulator on an authorized KVM-capable host or use owned hardware, not an ordinary container with no `/dev/kvm`.

Pre-provision permitted tools and caches through the approved platform: JDK 17, Gradle 8.9, Android SDK Platform 35, Build Tools 35.0.0, NDK 28.2.13676358, Rust from the integrated workspace toolchain (with `aarch64-linux-android` and `x86_64-linux-android`), cargo-ndk, Python 3, and the locked Cargo plus Gradle dependency caches. Use an SDK whose license has already been accepted by an authorized human. Lock the integrated Cargo workspace with the Android dependencies included; do not generate or update it in the build script. The script runs offline, does not install anything, and does not create signing keys. The packet adapter is registry-pinned `ipstack` 1.0.0; the build checks its locked package's license for permissive compatibility and copies its upstream notices into the APK. The complete app still needs a dependency/license review before distribution.

```sh
export ANDROID_HOME=/absolute/path/to/approved-sdk
bash android/build-apk.sh release
# Expected outputs in android/app/build/outputs/apk/release/: arm64-v8a, x86_64 and universal unsigned APKs.
```

The local build script produces unsigned APKs. Confirm `lib/arm64-v8a/librouteproxy_android.so` and `lib/x86_64/librouteproxy_android.so` in the matching split and both in the universal APK. Confirm generated `assets/third-party/ipstack-1.0.0/` notices and ZIP/ELF 16 KiB alignment (SDK `zipalign -c -P 16 -v 4` and NDK `llvm-readelf -lW`, respectively). Record artifact checksums. Sign only in the approved release signing service, outside this script, and verify the resulting APK signature before the physical-device release test.

For debug/instrumentation, use a previously provisioned disposable Android-standard debug keystore on an authorized test host, never a private release key. `test` runs connected instrumentation, installing debug/test APKs on the connected test devices. Attach only the intended test targets.

```sh
export ROUTEPROXY_DEBUG_KEYSTORE=/absolute/path/to/existing-approved-debug.keystore
bash android/build-apk.sh test
```

`NativeContractTest` exercises validation, profile rejection, live SOCKS5 data, bad reload rollback, persisted public identity and listener rebinding. `VpnPacketTest` injects IPv4 DNS packets over a datagram descriptor, checks that the engine contacts only the configured fixture resolver, verifies real answers, distinct virtual addresses for a shared upstream IP and NXDOMAIN. It does not activate `VpnService`, verify Linux routing, or prove no leakage from other apps. Rust mapping tests are Android-target tests; the workspace host build does not compile Android JNI. Run the Android cross-build first, rather than treating host Cargo success as an APK result.

## Physical device acceptance gates (still required)

1. On a stock arm64 device, select explicit proxy and reach a private-only test origin through a compatible host exit from a browser using HTTP CONNECT. Query A and TXT using the DNS listener. Verify authorized peer identity, remote destination and resolver counters, then take the exit down and verify proxy failure/SERVFAIL with zero local target DNS/target dial attempts. Confirm rejected unpaired clients and an occupied listener port. Check second-app access and document loopback limitations.
2. Repeat in VPN mode with consent, a second app and no explicit proxy configuration. Use two names sharing one real address with different routes; confirm both IPv4 and IPv6 hostname attribution, and test DNS/TCP retry, stale/real IP denial, Private DNS, app-owned DoH, HTTPS hints, QUIC/UDP delivery on capable exits and denial without direct egress on stream-only exits. Then select real-answer mode and verify explicit CIDR policy with wire answers intact.
3. Exercise screen-off, Wi-Fi-to-cellular and reverse handover, forced relay, user stop, OS consent revocation, re-entry and repeated start/stop. Check clean network restoration and retain a signed release trace separately from debug instrumentation results.
