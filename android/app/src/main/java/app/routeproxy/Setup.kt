package app.routeproxy

import android.net.InetAddresses
import java.net.InetSocketAddress
import java.net.Socket

internal enum class Provider(val title: String, val id: String, val guide: String, val help: String) {
    ORBOT("Orbot", "orbot", "Start Orbot and wait for Tor to connect. Use its local SOCKS5 listener, not HTTP. Check the port in Orbot; 9050 is a starting point. Leave Orbot’s VPN mode off if you want to use RouteProxy’s device VPN.", "https://orbot.app/"),
    EOS("/e/OS Advanced Privacy", "eos", "Enable Hide My IP in Advanced Privacy. For *.onion you need a Tor SOCKS5 listener exposed to other apps. Enter its confirmed port. If this build does not expose one, use Orbot. For public sites only, you can instead use the active Android VPN.", "https://doc.e.foundation/os/apps/advanced-privacy/"),
    TAILSCALE("Tailscale", "tailscale", "Connect the Tailscale Android app to your tailnet. Allow RouteProxy and copy the destination device’s Tailscale IP. Tailscale uses WireGuard internally, not a standalone .conf export. Use Explicit proxy and keep Tailscale connected.", "https://tailscale.com/docs/install/android"),
    ZEROTIER("ZeroTier", "zerotier", "Join the network in ZeroTier One. Ask its administrator to authorize this device and copy the managed IP of the destination. Use Explicit proxy. ZeroTier is not a WireGuard profile.", "https://docs.zerotier.com/quickstart/"),
    MULLVAD("Mullvad", "mullvad", "Open the WireGuard configuration generator. Select a key for this device, choose a server and download the configuration. Extract a single .conf from any ZIP before importing.", "https://mullvad.net/en/help/wireguard-android"),
    PROTON("Proton VPN", "proton", "Sign in to Proton VPN. Under Downloads → WireGuard configuration, name this device, select a server and create the file. Download the .conf, not an OpenVPN profile.", "https://protonvpn.com/support/wireguard-configurations"),
    IVPN("IVPN", "ivpn", "Use IVPN’s account area to generate a WireGuard configuration for this device. Choose a server and download a single-peer .conf with the interface private key and numeric DNS server.", "https://www.ivpn.net/knowledgebase/general/do-you-offer-openvpn-wireguard-config-files/"),
    CUSTOM("Other WireGuard provider", "wireguard", "Get a single-peer .conf with Interface Address, PrivateKey and a numeric DNS server, plus Peer PublicKey, Endpoint and AllowedIPs covering the DNS server. Scripts are never run. Use the raw configuration, not a ZIP or QR image.", "https://www.wireguard.com/quickstart/");
    val tor get() = this == ORBOT || this == EOS
    val mesh get() = this == TAILSCALE || this == ZEROTIER
    val external get() = mesh || this == EOS
}

internal object Setup {
    fun name(value: String): String = value.trim().also {
        require(it != "deny" && it.matches(Regex("[A-Za-z0-9_-]{1,64}"))) { "Choose a unique name using letters, numbers, - or _." }
    }
    fun port(value: String): Int = value.trim().toIntOrNull()?.takeIf { it in 1..65535 }
        ?: throw IllegalArgumentException("Enter a SOCKS5 port from 1 to 65535.")
    fun suffix(value: String): String = value.trim().removePrefix(".").removeSuffix(".").lowercase().also {
        require(it.length in 1..253 && !InetAddresses.isNumericAddress(it) && it.split('.').all { part ->
            part.matches(Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))
        }) { "Enter one domain without a scheme, path or wildcard." }
    }
    fun network(value: String): String {
        val ip = value.trim().substringBefore('/')
        require(!ip.contains('%') && InetAddresses.isNumericAddress(ip)) { "Enter a numeric device IP or network CIDR." }
        val addr=InetAddresses.parseNumericAddress(ip)
        val bits=addr.address.size * 8
        val width=if ('/' in value) value.trim().substringAfter('/').toIntOrNull() ?: -1 else bits
        require(width in 1..bits && !addr.isAnyLocalAddress && !addr.isMulticastAddress && !addr.isLoopbackAddress) { "Use a specific network or device, not a default route or local address." }
        val data=addr.address
        require((width until bits).all { data[it/8].toInt() and (128 shr (it%8)) == 0 }) { "Use the network base for a CIDR, or enter just the device IP." }
        return "${addr.hostAddress}/$width"
    }
    fun local(text:String, provider:Provider, id:String, host:String, value:String, rule:DomainRule = DomainRule.create(host,"",false)):String {
        require(provider == Provider.ORBOT)
        return rule.append(text.trimEnd()+"""

[exits.${name(id)}]
kind = "socks5"
address = "127.0.0.1:${port(value)}"
dns = "https://cloudflare-dns.com/dns-query"
""", id)
    }
    fun privacy(text:String,id:String,host:String,rule:DomainRule = DomainRule.create(host,"",false)):String = rule.append(text.trimEnd()+"""

[exits.${name(id)}]
kind = "android_vpn"
address = "eos"
dns = "https://1.1.1.1/dns-query"
""",id)
    fun mesh(text:String, provider:Provider, id:String, value:String):String {
        require(provider.mesh)
        return text.trimEnd()+"""

[exits.${name(id)}]
kind = "android_vpn"
address = "${provider.id}"
dns = "none"

[[rules]]
cidr = "${network(value)}"
exit = "${name(id)}"
"""
    }
    fun tor(text: String, id: String, rule: DomainRule, value: String): String {
        val key = name(id)
        return rule.append(text.trimEnd() + """

[exits.$key]
kind = "tor"
address = "127.0.0.1:${port(value)}"
dns = "remote"
""", key)
    }
    fun probe(port: Int):Boolean = runCatching {
        Socket(java.net.Proxy.NO_PROXY).use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1",port),1800)
            socket.soTimeout=1800
            socket.getOutputStream().write(byteArrayOf(5,1,0))
            socket.getInputStream().read()==5 && socket.getInputStream().read()==0
        }
    }.getOrDefault(false)
}
