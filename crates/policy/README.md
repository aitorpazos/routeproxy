# RouteProxy policy

`Policy::parse(&str)` validates TOML without networking; it also reads local fixture files. `Policy::load(&str).await` can fetch required HTTPS PAC feeds. Either returns a complete immutable routing/PAC snapshot or fails. Keep the prior snapshot on a failed reload; its feeds retain their original expiry. `route(host)` returns the first matching decision's ordered exits, or an error on denial. `explain(host)` adds the canonical host, matched rule, browser action, and snapshot generation without resolving the target. `pac()` produces a browser script, not an access-control boundary.

## Routing

Start with `version = 1`, `default` (named exit or `deny`), `unknown_ip` (named exit or `deny`), and `[listen]` with `socks5`, `http`, `dns`, and `pac` socket addresses. The `[peer]` and `[auth]` tables are reserved for the runtime.

- Names are lower-case IDNA ASCII with at most one terminal root dot removed. `[[rules]]` accepts one of `exact`, `suffix`, `regex`, or `cidr` and an `exit`. A local suffix covers the apex and subdomains, not deceptive string suffixes. First local match wins, then the first applicable PAC feed in declared order, then `default`.
- IP literals (including bracketed IPv6) only consult CIDRs and `unknown_ip`. IPv4-mapped IPv6 canonicalizes to IPv4. Ambiguous address spellings, invalid hostnames, unspecified and multicast addresses and the IPv4 limited broadcast are not routable. No reverse lookup is used.
- `kind = "direct"` supports `dns = "system"`, `udp://IP:PORT`, `tcp://IP:PORT`, and HTTPS DoH. `pac = "through"` (default) sends browsers through the engine; `pac = "skip"` delegates browser connections and resolution to the browser. `socks5` requires `address` and DNS/TCP or DoH; `http` requires `address` and DoH; `iroh` requires a valid `peer_id` and `dns = "peer"` (no network address).
- Generated PAC never contains upstream endpoints or an implicit `; DIRECT`. `[pac] advertise = "host:port"` overrides the HTTP listener address presented to clients. Use it for wildcard or ephemeral HTTP listeners and when a client must reach the engine through a different address. `[pac] all_through = true` suppresses every bypass without changing the engine's routing. IP addresses always go through the engine; use a through exit for CIDRs and `unknown_ip`, or use the all-through profile.

## WireGuard

[WireGuard exits](../../docs/wireguard.md) accept a numeric UDP/TCP resolver inside `allowed_ips`. Keys and endpoints are not included in `Exit` or `Decision` output. An imported PAC proxy token may be mapped to a WireGuard exit, but its alternatives must all reference that same tunnel.

## PAC feeds

Each `[[pac.sources]]` chooses one `url` (`https://`, or a local `file:///…` fixture) or `path` (a local fixture, relative to the process working directory). Map literal PAC tokens to approved non-direct exits, e.g. `map = { "SOCKS5 office.example:1080" = "office" }`. Tokens are identifiers for the mapping; the fetched script cannot introduce a route or proxy address. `PROXY`, `SOCKS`, and `SOCKS5` are supported.

The importer accepts a `function FindProxyForURL(url, host)` with ordered `if`/`else if` returning strings: `host ==`/`===`, `dnsDomainIs(host, "suffix")`, and `shExpMatch(host, "glob")` with `*` and `?`. It requires a final literal return, allows braces and comments, and rejects unsupported syntax with a source index and location. `dnsDomainIs` is a raw suffix check rather than a label-boundary check. Downloaded JavaScript is never run. Predicates observe canonical names, not URL paths or target IPs.

- `direct = "continue"` leaves the entire current source on a standalone `DIRECT`. `"through"` selects daemon passthrough. `"skip"` also permits browser bypass. Through/skip use system DNS for daemon traffic unless this source specifies a named `direct_exit`.
- Proxy alternatives keep their returned order; all must share a DNS trust boundary. Distinct proxy endpoints need a matching explicit `dns_trust` label on their exits. This is an operator assertion about equivalent resolver and target-DNS trust, not a way to make inaccessible resolvers equivalent. Iroh alternatives can only share the same peer ID. Trailing `DIRECT` additionally requires `fallback_direct = "local"` naming a non-skip direct exit with the same explicit trust label. The engine may try it only before sending application bytes. Browser output is still a single `PROXY` in this case.
- HTTPS feeds require certificate validation and public unicast destinations. Resolution uses the underlying bootstrap resolver, then pins the validated addresses; no proxy chain, ambient proxy, private address, or redirect is used. Each fetch is limited to 64 KiB and 8 seconds. Keep bootstrap DNS independent of RouteProxy when integrating OS or VPN DNS. Local fixture files are trusted configuration inputs, not an exception allowing private HTTPS destinations.
- HTTPS feeds expire after `max_age_seconds` (default 3600, range 1–86400). Local fixtures do not expire unless set explicitly. After expiry, traffic reaching that feed is denied rather than falling through to a later source or default; earlier local and imported matches can still win. The PAC stops emitting a skip behind the expired feed on re-evaluation. Browsers may cache prior results and their clocks may differ; use all-through plus enforced network controls when bypass must never occur. Refresh more frequently than the shortest configured TTL.
- Rust regex matching and emitted browser matching are bounded. The browser uses finite-state tables, not JavaScript backtracking regexes from a profile. A regex needed to prove safe precedence before a skip must fit the table limit; use exact/suffix rules or all-through if it cannot be translated.

## Verification

Run in the sandbox, from the standalone crate: `cargo test --locked`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo build --locked --example pac_fixture`. With real Chromium and Firefox ESR installed, run `python3 tests/browser.py target/debug/examples/pac_fixture`. The harness serves the generated PAC to both browsers and compares traffic seen at a recording local HTTP proxy and origin with independent expectations and Rust decisions. Representative sanitized feeds, not production PAC scripts, are in `tests/fixtures/`.

For an opt-in live HTTPS check, run `python3 tests/https_smoke.py target/debug/examples/pac_fixture https://httpbin.org` in the sandbox. It tests a synthetic required feed, redirect rejection, the byte cap and denial of a loopback source. It does not send local profiles or imported feed contents to the service.
