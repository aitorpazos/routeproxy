# Routing through WireGuard

A WireGuard exit is a client for one remote peer. It opens an ordinary UDP socket to the peer and runs its own IP stack in the RouteProxy process. It never runs wg-quick, changes OS routes or DNS, or needs an OS WireGuard adapter. Configure one exit per VPN. Matching traffic starts the tunnel on demand; the tunnels can stay active concurrently. A successful profile check does not imply a handshake.

## Android

1. In **Profile**, choose **Import WireGuard .conf**. Select a trusted file with one `[Interface]` and one `[Peer]`.
2. Give the exit a unique name. Choose a DNS suffix such as `home.test`, destination CIDRs, or both. These select the exit; **AllowedIPs** separately limits what it can reach. New rules go last, so review any earlier catch-all rules.
3. Choose **Validate and add**. Repeat for other files. Save to persist; apply to update a running profile or start a new session. Check the route preview before use.
4. Choose **Explicit proxy** to leave the system VPN slot available. Configure the client for HTTP or SOCKS5 with remote resolution. The system’s existing VPN may still route or restrict RouteProxy’s outer UDP packets. This does not bypass Android lockdown or another VPN’s network restrictions.
5. Alternatively, select **Device VPN → Virtual DNS addresses** and approve Android’s VPN prompt. Only RouteProxy occupies the VPN slot. Its internal tunnels do not compete for it. Android VPN mode cannot coexist with a second system VPN in that profile. Device VPN carries TCP, virtual-resolver DNS, UDP and [additional IP protocols](../android/README.md#always-on-and-ip-routing) through the selected tunnel. Explicit clients can use SOCKS5 UDP ASSOCIATE.

The importer accepts interface Address, PrivateKey, DNS and optional MTU, plus peer Endpoint, PublicKey, AllowedIPs, optional PresharedKey and PersistentKeepalive. The first numeric DNS address is used. It must be reachable over the tunnel. Search domains are not installed. Remove unsupported settings such as ListenPort, Table or hooks from a **copy** before import; scripts are never executed. If a provider omits DNS, add an approved in-tunnel resolver to the copy. A provider with multiple peers needs separate single-peer profiles.

## CLI and editable TOML

Start from `examples/routeproxy.toml`. Append the following, replacing the example endpoints, addresses and key placeholders. Use different client credentials on each concurrently connected device to avoid WireGuard endpoint roaming between them. The remote peer must authorize each client's tunnel address and provide routing and DNS for the requested resources.

```toml
[exits.home]
kind = "wireguard"
endpoint = "192.0.2.10:51820"
private_key = "<home client private key>"
public_key = "<home peer public key>"
# preshared_key = "<optional peer PSK>"
addresses = ["10.88.0.2/32"]
allowed_ips = ["10.88.0.0/24"]
dns = "udp://10.88.0.1:53"
persistent_keepalive = 25
mtu = 1380

[exits.office]
kind = "wireguard"
endpoint = "office-vpn.example:51820"
private_key = "<office client private key>"
public_key = "<office peer public key>"
addresses = ["10.88.0.2/32"]
allowed_ips = ["10.88.0.0/24"]
dns = "tcp://10.88.0.1:53"

[[rules]]
suffix = "home.test"
exit = "home"

[[rules]]
regex = '(^|\.)office\.test$'
exit = "office"

[[rules]]
cidr = "10.88.0.0/24"
exit = "home"
```

These exits intentionally reuse both client and DNS addresses. `git.home.test` and `git.office.test` can return the same IP yet reach different servers. A bare `10.88.0.1` has no domain context and goes to `home` in this example. Do not expect identical IP rules to disambiguate networks. Applications doing their own encrypted DNS may lose hostname attribution. To avoid any direct default for unmatched names, set `default = "deny"` and keep `unknown_ip = "deny"`.

```sh
chmod 600 profile.toml
routeproxy check -c profile.toml
routeproxy explain git.office.test -c profile.toml
routeproxy run -c profile.toml
# In a second terminal:
routeproxy resolve git.office.test -c profile.toml
curl --socks5-hostname 127.0.0.1:1080 https://git.office.test/
curl -x http://127.0.0.1:8080 https://git.home.test/
```

## Boundaries

- Configure one IPv4 and/or one IPv6 interface address in CIDR notation. Allowed networks are canonical CIDRs; `/0` applies inside this exit only. The client must have an address of the matching family. IP literals and resolved targets must pass AllowedIPs; inbound packets are filtered by source and destination. Use standard padded Base64 keys. MTU 1280–1420, default 1380. Keepalive is in seconds; zero or omission disables it. UDP payloads larger than the inner MTU are not fragmented.
- DNS uses a numeric `udp://` or `tcp://` resolver **inside the same tunnel**. A truncated UDP response retries via TCP. Peer failure does not retry another tunnel or system DNS. The DNS listener does not cache WireGuard responses. The OS or client may still cache them. Use a numeric **outer** endpoint to avoid a bootstrap lookup; for a hostname, the host resolves the endpoint before handshake. The selected endpoint stays pinned until restart or reconfiguration. Use a reachable numeric endpoint if the name has multiple records.
- Changes to rules reuse unchanged tunnels. Existing streams retain the old policy. Stop and restart to revoke active flows immediately. The same client/peer pair must not be duplicated across exits; map multiple rules to one exit instead. A PAC token can map to a WireGuard exit; cross-tunnel fallback is rejected even with identical DNS IPs.
- Treat both TOML and `.conf` as secrets. The Android editor contains key material; it blocks outbound clipboard actions and the saved profile uses private, non-backed-up app storage, not a separate encrypted vault. On desktop keep profiles outside Git and restrict permissions. Do not share screenshots, profile files or keys. Keep proxy listeners on loopback; other local applications may be able to use them. `[auth]` covers inbound HTTP/SOCKS, not DNS or PAC.

## Independent interoperability check

From the repository root with Go, Rust, Python 3 and curl, run:

```sh
cargo build --locked --release -p routeproxy
(cd tests/wireguard && go build -mod=readonly -o ../../target/wg-fixture .)
python3 tests/wireguard/interop.py target/release/routeproxy target/wg-fixture
```

The fixture creates two userspace wireguard-go peers on ephemeral UDP ports with fresh credentials in a temporary directory. It verifies overlapping addresses, both DNS transports, SOCKS5 TCP/UDP, HTTP and tunnel failure isolation. It needs no system VPN or private network access.
