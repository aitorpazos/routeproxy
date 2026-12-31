# RouteProxy engine

Use `engine::start(profile, data_dir).await` inside a Tokio runtime with I/O and timers enabled. Keep the returned `Running` alive. `reload` validates a replacement before publishing it; existing connections and UDP associations keep their generation. Listener or `[peer]` changes require stop/start (including revocations). `stats` reports the generation, accepted TCP connections plus DNS datagrams, and failed handler tasks, not per-request protocol status. `stop().await` cancels sessions, closes the peer and releases listeners. Do not abandon the runtime before it finishes.

## Profile

```toml
version = 1
default = "local"
unknown_ip = "deny"
[listen]
socks5 = "127.0.0.1:1080"
http = "127.0.0.1:8080"
dns = "127.0.0.1:1053"
pac = "127.0.0.1:8090"
[exits.local]
kind = "direct"
pac = "through"
dns = "system"
[exits.office]
kind = "socks5"
address = "192.0.2.10:1080"
dns = "tcp://192.0.2.53:53"
[exits.web]
kind = "http"
address = "192.0.2.20:3128"
dns = "https://resolver.example/dns-query"
[[rules]]
suffix = "office.test"
exit = "office"
[[rules]]
suffix = "web.test"
exit = "web"
```

Documentation addresses are placeholders. For a paired `kind = "iroh"` exit set `peer_id` to the verified endpoint ID and `dns = "peer"`. Configure reachability and client ACLs as described by the peer crate. The peer client starts on first use; `[peer] enabled = true` starts a server at startup and requires an explicit allowlist. The data directory holds the identity, not a copy of the profile.

Optional `[auth]` requires both `username` and `password` strings (1–255 UTF-8 bytes each, no colon in username). Supply them through a protected profile, not version control. This selects RFC 1929 on SOCKS5 and HTTP Basic on the proxy, not the parent. Plain HTTP and SOCKS do not encrypt credentials; use loopback or a trusted encrypted transport. Non-loopback HTTP/SOCKS binds require auth. DNS and `GET /proxy.pac` are unauthenticated, loopback only. Loopback does not isolate apps or users.

## Tor

Point a dedicated exit at an independently managed, trusted Tor SOCKS listener. RouteProxy does not start Tor or verify the listener's identity.

```toml
[exits.hidden]
kind = "tor"
address = "127.0.0.1:9050"
dns = "remote"

[[rules]]
suffix = "onion"
exit = "hidden"
```

Use a numeric loopback address and place this rule before broader matches. Send the hostname in HTTP CONNECT or SOCKS5 CONNECT rather than resolving it first. Tor uses TCP only, with no proxy alternatives or direct fallback. Raw DNS questions for `onion`, its subdomains, and other names routed to Tor receive local NXDOMAIN. These controls cover traffic handled by RouteProxy, not independent browser or OS DNS.

## WireGuard

See [WireGuard exits](../../docs/wireguard.md). Each named exit has a lazy, independent userspace stack. Only the configured outer endpoint is bootstrapped by the host. A policy reload shares unchanged tunnel instances; network changes require reconnecting to refresh the endpoint. WireGuard routes skip the DNS cache.

## Boundaries

- HTTP/1.x: one request per connection. CONNECT uses authority form. Forwarding accepts an absolute HTTP URL and matching Host. No TLS interception or WebSocket upgrade. Parent proxies must accept unauthenticated connections. Only pre-payload connection failures can advance to an explicitly configured stream alternative.
- UDP ASSOCIATE: send unfragmented datagrams from the control connection's IP and a stable UDP port. The relay supports direct, WireGuard and SOCKS5 routes (same-IP parent relay); unsupported datagrams are dropped, never sent directly. UDP port 53 uses the DNS router. BIND is rejected. Each association permits 32 active destinations. Keep the TCP channel open.
- DNS accepts one question per packet, over UDP or length-prefixed TCP. Routing uses the question name and only the ordered exits approved for it. Direct DNS supports `udp://IP:port` (TCP retry on truncation), `tcp://IP:port`, HTTPS and `system`. `system` uses the OS for direct target lookup and the first `/etc/resolv.conf` nameserver for raw DNS. Where unavailable (notably Android and Windows), configure an explicit resolver for raw queries. Do not point the underlying resolver at this service. Use numeric control-plane addresses where the OS resolver is not independent. Verify private zone reachability at deployment; the peer exit probes its configured resolver, not every target zone.
- SOCKS5 transports DNS via TCP or DoH. HTTP parents tunnel HTTPS DNS with CONNECT. DoH uses POST, public WebPKI roots and no redirects. Exhausted resolver paths produce SERVFAIL. A bounded positive cache ages TTLs per generation; peer and multi-exit routes bypass it. Expiring feeds refresh before expiry. Browser PAC settings do not route arbitrary device DNS. Android TUN capture, attribution, socket protection and consent are outside this crate.

Run `cargo test -p engine` for controlled loopback fixtures. No public DNS or relay is required by these tests.
