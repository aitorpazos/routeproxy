# RouteProxy peer transport

Iroh 1.7.0, ALPN `routeproxy/1`. This is not an `iroh-socks5` endpoint. Each installation has its own persistent identity. Compare the output of `routeproxy peer-id` over a trusted channel, using the same data directory the service will use. Never transmit `peer.key`. Use a private, local, non-roaming directory (on Windows restrict the inherited ACL to the service account; on Android use app-private storage excluded from backup). Unix creation uses owner-only permissions; an existing key with group or other permissions fails closed.

## Direct pairing

Add the following to the **exit** profile, replacing all placeholders. `bind` is a local Iroh UDP socket, not an HTTP or SOCKS listener. Permit inbound UDP on that port only as appropriate for the network.

```toml
[peer]
enabled = true
bind = "0.0.0.0:35410"

[[peer.clients]]
id = "<client-public-endpoint-id>"
cidrs = ["10.24.0.0/16", "fd42:24::/48"]
ports = [443, 8443]
resolver = "10.24.0.53:53"
```

Add this to the **client** profile (including either Android mode), replacing the ID in both places and the example address with the exit's reachable UDP address. Route the intended domains to `home` in the policy.

```toml
[exits.home]
kind = "iroh"
peer_id = "<exit-public-endpoint-id>"
dns = "peer"

[peer.direct]
"<exit-public-endpoint-id>" = "192.0.2.10:35410"
```

`enabled` defaults to false and controls serving, not outgoing connections. The engine can start a client lazily. Each `direct` entry supplies one numeric socket address, not a trust override. Omit `bind` for Iroh's default ephemeral sockets. A peer ID authenticates the connection but does not by itself locate the peer with discovery disabled.

## Relays and discovery

For an approved shared Iroh relay, set `relay = "https://relay.example.org"` **inside `[peer]` on both sides**. This works without `direct`; leave direct transport enabled for hole punching and relay fallback. To force the relay, add `relay_only = true` on both sides and omit `bind` and `[peer.direct]`. HTTP is allowed only on 127.0.0.1 for the local test relay. No public discovery or default relay is enabled by default.

`discovery = true` opts into Iroh's N0 preset, including external address publication and lookup, and its default relays unless `relay` overrides them. Use only with permission to publish endpoint metadata. Do not enable this for private-only deployments. Control-plane DNS for relay/discovery must not recurse through RouteProxy. On Android initialize the process JNI/NDK context once before starting Iroh, and forward connectivity changes to `Peer::network_change()` or restart the endpoint. VPN mode must keep the hosting app's own sockets outside its TUN. This crate does not implement TUN interception or socket protection.

## Exit enforcement

- Serving requires at least one `[[peer.clients]]` with a unique authenticated endpoint ID, nonempty network-aligned CIDRs, nonempty nonzero TCP ports and a numeric DNS/TCP resolver. Add one table per client. The CIDRs and ports form a Cartesian product. The resolver is a separate permission; every allowed client can submit single-question DNS queries of arbitrary type to its assigned resolver. Use a restricted resolver if zone visibility matters. Startup checks TCP reachability once per distinct resolver without sending a question, not zone correctness.
- The exit resolves hostnames via that resolver, checks A and AAAA candidates individually and dials only a checked numeric address. IPv4-mapped IPv6 is checked as IPv4. Broad grants do not automatically include loopback, private, link-local or common cloud metadata destinations; use narrow explicit grants. Unspecified and multicast addresses are rejected. No client-directed resolver, system target lookup, BIND, arbitrary UDP or automatic local fallback.
- To revoke a client, **stop the exit**, remove its table and restart. Stop terminates existing sessions. Disable serving if no clients remain. Peer configuration is not hot-reloaded.

## Wire contract and checks

One authenticated connection per request, one bidirectional stream. Integers are unsigned big-endian. Request: opcode (u8), payload length (u16), payload. Opcode 1: port (u16) followed by 1–253 bytes of normalized ASCII hostname or IP literal. Opcode 2: one raw DNS packet (12–65535 bytes). Response: status (u8), zero on success, nonzero or stream closure on error. CONNECT succeeds only after the destination accepts TCP, then carries raw bytes with independent half-closes. DNS success carries a u16 length and unmodified wire response. The exit admits up to 128 concurrent handlers, bounds setup phases to 15 seconds and expires tunnels after five minutes without forwarding progress.

Run `cargo test -p peer` for loopback direct, DNS/TCP, ACL, identity and local forced-relay/revocation fixtures. No public relay is needed. A local relay test is not evidence of NAT traversal on a cellular network or Android lifecycle behavior.
