package app.routeproxy

import android.net.InetAddresses
import java.util.Base64

/** Translates a single-peer wg-quick file. It never brings up an Android VPN or runs hooks. */
internal class WireGuardImport private constructor(
    private val privateKey: String,
    private val publicKey: String,
    private val presharedKey: String?,
    private val endpoint: String,
    private val addresses: List<String>,
    private val allowedIps: List<String>,
    private val dns: String,
    private val keepalive: Int?,
    private val mtu: Int?,
) {
    // Only fixed diagnostics (and parser line numbers) may be displayed to the user.
    class Failure internal constructor(message: String) : IllegalArgumentException(message)

    fun appendTo(profile: String, exitName: String, domain: String, networks: String, pattern: DomainRule? = null): String {
        val name = exitName.trim()
        if (!exitId.matches(name) || name == "deny") {
            throw Failure("Use an exit name of 1–64 letters, digits, hyphens or underscores, other than ‘deny’.")
        }
        val suffix = domain.trim().removePrefix(".").removeSuffix(".").lowercase()
        if (domain.isNotBlank() && (!hostname(suffix) || ipWidth(suffix) != null)) {
            throw Failure("Enter a DNS suffix such as home.test, or leave it blank.")
        }
        val cidrs = if (networks.isBlank()) emptyList() else commaList(networks).map {
            cidr(it) ?: throw Failure("Enter comma-separated IPv4 or IPv6 CIDRs, such as 10.1.0.0/16.")
        }
        if (pattern == null && suffix.isEmpty() && cidrs.isEmpty()) throw Failure("Enter a DNS suffix, a destination CIDR, or both.")

        // Every interpolated value is validated as a literal before reaching this point.
        // Append rather than rewriting the user's TOML; native validation catches collisions
        // and profiles whose table/array syntax cannot be extended this way.
        return buildString {
            append(profile.trimEnd()).append("\n\n[exits.$name]\n")
            appendLine("kind = \"wireguard\"")
            appendLine("dns = \"udp://$dns:53\"")
            appendLine("private_key = \"$privateKey\"")
            appendLine("public_key = \"$publicKey\"")
            appendLine("endpoint = \"$endpoint\"")
            appendLine("addresses = ${tomlArray(addresses)}")
            appendLine("allowed_ips = ${tomlArray(allowedIps)}")
            presharedKey?.let { appendLine("preshared_key = \"$it\"") }
            keepalive?.let { appendLine("persistent_keepalive = $it") }
            mtu?.let { appendLine("mtu = $it") }
            if (pattern != null) append(pattern.append("", name))
            if (suffix.isNotEmpty()) append("\n[[rules]]\nsuffix = \"$suffix\"\nexit = \"$name\"\n")
            cidrs.forEach { append("\n[[rules]]\ncidr = \"$it\"\nexit = \"$name\"\n") }
        }
    }

    private enum class Section { INTERFACE, PEER }
    private enum class Field(val label: String, val section: Section, val list: Boolean = false) {
        PRIVATE_KEY("PrivateKey", Section.INTERFACE),
        ADDRESS("Address", Section.INTERFACE, true),
        DNS("DNS", Section.INTERFACE, true),
        MTU("MTU", Section.INTERFACE),
        PUBLIC_KEY("PublicKey", Section.PEER),
        PRESHARED_KEY("PresharedKey", Section.PEER),
        ENDPOINT("Endpoint", Section.PEER),
        ALLOWED_IPS("AllowedIPs", Section.PEER, true),
        KEEPALIVE("PersistentKeepalive", Section.PEER),
    }

    companion object {
        private val fields = Field.entries.associateBy { it.label.lowercase() }
        private val hooks = setOf("preup", "postup", "predown", "postdown")
        private val unsupportedOptions = mapOf("listenport" to "ListenPort", "fwmark" to "FwMark",
            "table" to "Table", "saveconfig" to "SaveConfig")
        private val exitId = Regex("[A-Za-z0-9_-]{1,64}")
        private val dnsLabel = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
        private val ipv4Part = Regex("0|[1-9][0-9]{0,2}")
        private val ipv6Chars = Regex("[0-9A-Fa-f:.]+")
        private val digits = Regex("[0-9]+")
        private val keyShape = Regex("[A-Za-z0-9+/]{43}=")
        private val zeroKey = "A".repeat(43) + "="

        fun parse(source: String): WireGuardImport {
            val sections = mutableSetOf<Section>()
            val values = mutableMapOf<Field, MutableList<String>>()
            var section: Section? = null
            source.removePrefix("\uFEFF").lineSequence().forEachIndexed { index, raw ->
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) return@forEachIndexed
                fun fail(message: String): Nothing = throw Failure("Line ${index + 1}: $message")
                if (line.startsWith('[')) {
                    val next = when (line.lowercase()) {
                        "[interface]" -> Section.INTERFACE
                        "[peer]" -> Section.PEER
                        else -> fail("Unsupported section; use [Interface] and [Peer].")
                    }
                    if (!sections.add(next)) fail("Use exactly one [Interface] and one [Peer].")
                    section = next
                    return@forEachIndexed
                }
                if (section == null) fail("Expected a section header before any fields.")
                val equals = line.indexOf('=')
                if (equals < 1) fail("Expected a key = value setting.")
                val key = line.substring(0, equals).trim().lowercase()
                if (key in hooks) fail("WireGuard scripts and hooks are unsupported and are never run.")
                val field = fields[key] ?: fail(unsupportedOptions[key]?.let { "$it is unsupported." }
                    ?: "Unsupported WireGuard field.")
                if (field.section != section) fail("${field.label} is in the wrong section.")
                val value = line.substring(equals + 1).trim()
                if (value.isEmpty()) fail("${field.label} cannot be empty.")
                if (!field.list && field in values) fail("Duplicate ${field.label} setting.")
                values.getOrPut(field) { mutableListOf() }.add(value)
            }
            if (sections.size != 2) throw Failure("Use exactly one [Interface] and one [Peer].")

            fun required(field: Field) = values[field] ?: throw Failure("Missing ${field.label}.")
            fun key(field: Field, value: String): String {
                // A WireGuard key is a canonical, padded Base64 encoding of 32 bytes.
                if (!keyShape.matches(value) || value == zeroKey ||
                    Base64.getEncoder().encodeToString(Base64.getDecoder().decode(value)) != value) {
                    throw Failure("${field.label} must be a nonzero, Base64-encoded 32-byte WireGuard key.")
                }
                return value
            }
            fun networks(field: Field, bare: Boolean = false) = required(field).flatMap(::commaList).map {
                cidr(it, bare) ?: throw Failure("${field.label} must contain numeric IPv4 or IPv6 addresses with valid prefixes.")
            }
            val dns = values[Field.DNS]?.flatMap(::commaList)?.firstOrNull { ipWidth(it) != null }
                ?: throw Failure("DNS must include a numeric DNS server address for this exit.")
            val endpoint = required(Field.ENDPOINT).single()
            if (!validEndpoint(endpoint)) throw Failure("Endpoint must be host:port or [IPv6]:port.")
            val keepalive = values[Field.KEEPALIVE]?.single()?.let {
                if (it.equals("off", ignoreCase = true)) null else {
                    val seconds = number(it, 0..65535) ?: throw Failure("PersistentKeepalive must be off or 0–65535 seconds.")
                    seconds.takeIf { seconds > 0 }
                }
            }
            val mtu = values[Field.MTU]?.single()?.let {
                number(it, 1280..1420) ?: throw Failure("RouteProxy supports WireGuard MTUs from 1280 to 1420.")
            }
            return WireGuardImport(
                key(Field.PRIVATE_KEY, required(Field.PRIVATE_KEY).single()),
                key(Field.PUBLIC_KEY, required(Field.PUBLIC_KEY).single()),
                values[Field.PRESHARED_KEY]?.single()?.let { key(Field.PRESHARED_KEY, it) },
                endpoint, networks(Field.ADDRESS, bare = true), networks(Field.ALLOWED_IPS, bare = true),
                if (':' in dns) "[$dns]" else dns, keepalive, mtu,
            )
        }

        private fun commaList(value: String) = value.split(',').map(String::trim)
        private fun tomlArray(values: List<String>) = values.joinToString(", ", "[", "]") { "\"$it\"" }
        private fun number(value: String, range: IntRange) =
            value.takeIf(digits::matches)?.toIntOrNull()?.takeIf { it in range }

        private fun hostname(name: String) = name.length in 1..253 && name.split('.').all(dnsLabel::matches)

        private fun ipWidth(host: String): Int? {
            if (':' in host) {
                return 128.takeIf { ipv6Chars.matches(host) && InetAddresses.isNumericAddress(host) }
            }
            val parts = host.split('.')
            return 32.takeIf { parts.size == 4 && parts.all { ipv4Part.matches(it) && it.toInt() <= 255 } }
        }

        private fun cidr(value: String, bare: Boolean = false): String? {
            val address = value.substringBefore('/')
            val width = ipWidth(address) ?: return null
            if ('/' !in value) return if (bare) "$address/$width" else null
            val prefix = number(value.substringAfter('/'), 0..width) ?: return null
            return "$address/$prefix"
        }

        private fun validEndpoint(value: String): Boolean {
            val split = value.lastIndexOf(':')
            if (split <= 0 || number(value.substring(split + 1), 1..65535) == null) return false
            val host = value.substring(0, split)
            if (host.startsWith('[') && host.endsWith(']')) return ipWidth(host.substring(1, host.length - 1)) == 128
            return hostname(host.removeSuffix("."))
        }
    }
}
