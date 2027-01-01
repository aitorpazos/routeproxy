<img src="art/routeproxy.svg" alt="" width="96" height="96">

# RouteProxy · 0.6.0

One Rust policy shared by a command-line daemon, browser PAC endpoint and Android app. Start on loopback. A PAC file controls cooperating applications only; it does not install a DNS server or guarantee access control.

## First run

Extract the package, open a terminal in its directory, and use `routeproxy.exe` on Windows or `./routeproxy` on Linux. For a source build, install Rust 1.96 and a C toolchain, run `cargo build --locked --release -p routeproxy`, and use `target/release/routeproxy` instead.

```sh
./routeproxy check --config examples/routeproxy.toml
./routeproxy explain a.printer.test --config examples/routeproxy.toml
./routeproxy run --config examples/routeproxy.toml
```

The starter profile uses local internet access, bypasses `printer.test` in the PAC and denies unknown IP literals. Configure a client to use **one** of these options:

- PAC: `http://127.0.0.1:8090/proxy.pac`
- HTTP including HTTPS tunnels: `127.0.0.1:8080`
- SOCKS5 with proxy DNS: `127.0.0.1:1080` (`curl --socks5-hostname 127.0.0.1:1080 https://example.org/`)
- Raw DNS: UDP or TCP `127.0.0.1:1053`. Test with `./routeproxy resolve example.org --config examples/routeproxy.toml`. Use an explicit upstream resolver if system nameservers are unavailable. Do not configure a DNS loop.

The daemon watches the profile. A rejected reload preserves the last valid configuration; on Unix send SIGHUP to refresh immediately. Restart when changing listeners, peer ACLs or identity. `peer-id --data-dir DIR` prints only the public identity. Keep DIR private; never share its contents. `pac export` prints the generated PAC. `upstreams status` probes configured proxy TCP ports; this is not full upstream authentication or a peer connectivity test. `explain` is offline and requires local PAC inputs; `check` loads feeds, not listeners or peer services.

## Guided setup and Linux ARM

Android: choose **Guided setup → Choose a provider** for Orbot, /e/OS Advanced Privacy, Tailscale, ZeroTier, Mullvad, Proton VPN, IVPN or another WireGuard file. Read the [mode and DNS requirements](android/README.md#guided-setup) before adding a route. The wizard adds rules to the editor; nothing connects until you start or apply.

Linux: choose `RouteProxy-linux-arm64.tar.gz` for 64-bit AArch64 GNU/Linux or `RouteProxy-linux-armv7.tar.gz` for 32-bit ARMv7 hard-float GNU/Linux. Match your installed OS, not just the processor. Both require glibc. See [cross-build and QEMU checks](packaging/linux-arm/README.md).

## WireGuard without system routes

[Configure one or more WireGuard exits](docs/wireguard.md) to carry matching TCP, DNS and SOCKS5 UDP traffic inside RouteProxy. On Android use **Import WireGuard .conf** once per tunnel. Explicit proxy mode does not request the Android VPN slot. Device VPN mode uses one Android VPN for all exits. For overlapping private networks choose separate suffixes and virtual DNS addresses. On desktop keep the profile private (`chmod 600` on Unix); no kernel WireGuard interface, elevated privileges or routing changes are required.

## Domain patterns and Iroh

Android: choose **Route preview → Add a domain rule** for an existing exit. Enter `*.example.org` to match subdomains only, `example.org` for the domain and its subdomains, or enable **Use regular expression** and test a sample hostname. TOML accepts `wildcard = "*.example.org"` or `regex = '^api[0-9]+\.example\.org$'` in a `[[rules]]` entry with `exit = "office"`. First match wins.

For `*.onion`, use a [dedicated local Tor SOCKS5 listener](android/README.md#onion-services). Generic SOCKS5, system DNS, and the Android VPN alone are not substitutes. **Trusted exits · Iroh** explains how to share your public ID, configure a [RouteProxy exit](crates/peer/README.md) and route matching domains through another device.

## Routing and feeds

[Policy reference](crates/policy/README.md) · [Listener, DNS, authentication and UDP limits](crates/engine/README.md) · [Iroh pairing, direct addresses, discovery and relays](crates/peer/README.md)

For a working example of multiple local PAC files, run from the source directory `crates/policy` using `../../target/release/routeproxy explain docs.test --config tests/fixtures/browser.toml`. Replace documentation-only proxy addresses before using the profile for traffic. Relative PAC paths resolve from the working directory. HTTPS feeds are validated as data, not executed. Arbitrary JS, path-dependent conditions and DNS helpers are intentionally rejected. Never point a source at the generated endpoint.

Local rules win over imported feeds. `direct = "continue"` allows another feed to decide; `skip` allows browser DIRECT and `through` connects directly **from the daemon**. Browser caches may retain an earlier decision. For strict use set `[pac] all_through = true` and configure the application to require the proxy. Use hostname-preserving clients: an IP alone cannot recover a domain. Only use unencrypted parent links on trusted networks. HTTP CONNECT does not proxy arbitrary UDP. No TLS interception. Verify each exit with a controlled hostname and resolver before trusting it for private traffic.

## Platforms

- Linux: run in foreground or use `packaging/systemd/routeproxy.service`. Install the binary in `/usr/local/bin` and a readable non-secret profile in `/etc/routeproxy/profile.toml` before enabling. For secrets, provision a dedicated service identity and restricted file permissions rather than making the profile world-readable.
- macOS: build with Xcode command line tools on a Mac. The optional LaunchAgent expects `/usr/local/bin/routeproxy` and `/usr/local/etc/routeproxy.toml`. Review `packaging/launchd/app.routeproxy.agent.plist` before loading. This is not a notarized distribution.
- [Windows service](packaging/windows/README.md): review service account, directory ACLs and firewall settings. The CLI works separately from the service wrapper. Cross-built binaries require native Windows validation.
- [Android](android/README.md): choose explicit proxy or grant VPN consent. Device VPN supports Android Always-on, routed DNS, TCP, UDP, ping and additional WireGuard IP protocols. See [exit capabilities and limits](android/README.md#always-on-and-ip-routing). Use virtual addresses for domain attribution. Other local apps can reach loopback listeners. Starting with v0.4.0 all release APKs use a [persistent Android signer](android/README.md#release-signing). For older disposable previews save your profile securely before the one-time uninstall, then pair your peers again. Do not use for sensitive production traffic without device qualification.

## Reproduction

Run `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`, then `cargo build --release --locked -p routeproxy`. On an isolated Linux test machine with Python 3 and curl, run `python3 tests/packaging.py` and each script in `tests/{commands,smoke,remote,peer_cli}.py` with the executable path as argument. They use local fixtures and fixed high ports. For Chromium/Firefox PAC testing see `crates/policy/tests/browser.py`. Android instrumentation must be run separately; the host Rust suite is not a device test.

## Continuous integration and releases

[CI](../../actions/workflows/ci.yml) runs on pushes to `main`, pull requests and manual dispatch. The Linux job runs formatting, Clippy, workspace tests and live CLI tests. Native macOS ARM64 and Windows x64 jobs build and exercise the CLI. Android builds both Rust ABIs and compiles the instrumentation suite; compilation is not a device test. Gradle can fetch dependencies in CI via `ROUTEPROXY_FETCH_GRADLE=1`; local builds remain offline by default. Pull requests do not receive a release signing key.

[Release](../../actions/workflows/release.yml) can be dispatched manually on `main` for a **dry run**. Download `release-bundle` from the run and verify it using `sha256sum -c SHA256SUMS.txt`. Manual runs never publish. To prepare a release, update the CLI version, Android versionName and Android versionCode, merge to `main`, and push a matching `vMAJOR.MINOR.PATCH` tag. The workflow checks the tagged revision is on main, reruns CI and collects Linux x64, ARM64 and ARMv7, macOS, Windows, ARM64, x86_64 and universal Android packages with checksums. The release signer runs in an isolated tag-only environment. CI and manual dry runs produce unsigned APKs. Only the tag-triggered final job can create a **draft release**; publication follows verification. Desktop archives are unsigned; macOS builds are not notarized.
