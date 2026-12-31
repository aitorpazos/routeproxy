package app.routeproxy

import android.view.View
import android.view.inputmethod.EditorInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Base64

@RunWith(AndroidJUnit4::class)
class WireGuardImportTest {
    // Synthetic 32-byte values for offline config validation only. Never start a tunnel.
    private val privateKey = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
    private val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
    private val psk = Base64.getEncoder().encodeToString(ByteArray(32) { 3 })
    private val config = """
        # Single-peer wg-quick fixture
        [Interface]
        PrivateKey = $privateKey # trailing comment
        Address = 10.1.0.2/32, fd00:1::2/128
        DNS = search.example, 10.1.0.1, fd00:1::53
        MTU = 1380

        [Peer]
        PublicKey = $publicKey
        PresharedKey = $psk
        Endpoint = vpn.example:51820
        AllowedIPs = 10.1.0.0/16
        AllowedIPs = fd00:1::/64
        PersistentKeepalive = 25
    """.trimIndent()

    @Test fun convertsWgQuickWithoutChangingExistingRules() {
        val existing = Profile.DEFAULT + "\n[[rules]]\nsuffix = \"existing.test\"\nexit = \"local\"\n"
        val exit = WireGuardImport.parse("\uFEFF" + config.replace("\n", "\r\n"))
        val profile = exit.appendTo(existing, "home", "Home.Test.", "10.1.0.0/16, fd00:1::/64")
        assertTrue(profile.startsWith(existing.trimEnd() + "\n"))
        for (line in listOf(
            "[exits.home]", "kind = \"wireguard\"", "dns = \"udp://10.1.0.1:53\"",
            "endpoint = \"vpn.example:51820\"", "addresses = [\"10.1.0.2/32\", \"fd00:1::2/128\"]",
            "allowed_ips = [\"10.1.0.0/16\", \"fd00:1::/64\"]", "persistent_keepalive = 25", "mtu = 1380",
            "suffix = \"home.test\"\nexit = \"home\"", "cidr = \"10.1.0.0/16\"\nexit = \"home\"",
            "cidr = \"fd00:1::/64\"\nexit = \"home\"",
            "private_key = \"$privateKey\"", "public_key = \"$publicKey\"", "preshared_key = \"$psk\"",
        )) assertTrue("Missing generated field or rule", profile.contains(line))
        assertFalse(profile.contains("search.example"))
        assertFalse(exit.toString().contains(privateKey))
        assertFalse(exit.toString().contains(psk))
    }

    @Test fun supportsIpv6DnsEndpointAndOptionalFields() {
        val minimal = config.lineSequence().filterNot {
            it.startsWith("PresharedKey") || it.startsWith("PersistentKeepalive") || it.startsWith("MTU")
        }.joinToString("\n").replace("search.example, 10.1.0.1, fd00:1::53", "fd00:1::53")
            .replace("vpn.example:51820", "[2001:db8::1]:51820")
            .replace("10.1.0.2/32", "10.1.0.2")
        val profile = WireGuardImport.parse(minimal).appendTo(Profile.DEFAULT, "v6", "", "fd00:1::/64")
        assertTrue(profile.contains("dns = \"udp://[fd00:1::53]:53\""))
        assertTrue(profile.contains("endpoint = \"[2001:db8::1]:51820\""))
        assertTrue(profile.contains("addresses = [\"10.1.0.2/32\", \"fd00:1::2/128\"]"))
        assertFalse(profile.contains("preshared_key"))
        assertFalse(profile.contains("persistent_keepalive"))
        assertFalse(profile.contains("mtu ="))
    }

    @Test fun importsTwoOverlappingExitsAndValidatesWithNativePolicy() {
        Native.initialize(InstrumentationRegistry.getInstrumentation().targetContext)
        val homeExit = WireGuardImport.parse(config)
        val home = homeExit.appendTo(Profile.DEFAULT, "home", "home.test", "10.1.0.0/16")
        val otherKey = Base64.getEncoder().encodeToString(ByteArray(32) { 4 })
        val officeExit = WireGuardImport.parse(config.replace("vpn.example", "office.example").replace(privateKey, otherKey))
        val office = officeExit.appendTo(home, "office", "office.test", "10.1.0.0/16")
        assertFalse("Native validation rejected two overlapping exits", Native.validate(office).startsWith("!"))
        assertTrue(Native.preview(office, "router.home.test").contains("home"))
        assertTrue(Native.preview(office, "router.office.test").contains("office"))
        assertTrue(Native.preview(office, "10.1.0.90").contains("home")) // first matching rule wins
        val duplicate = officeExit.appendTo(home, "home", "other.test", "")
        assertTrue("Native validation accepted a duplicate exit name", Native.validate(duplicate).startsWith("!"))
        val reusedKeys = homeExit.appendTo(home, "other", "other.test", "")
        assertTrue("Native validation accepted the same key pair under two exit names", Native.validate(reusedKeys).startsWith("!"))
    }

    @Test fun rejectsUnsupportedAndInvalidInputWithoutEchoingIt() {
        val marker = "fixture-value-do-not-echo"
        val cases = listOf(
            config.replace("MTU = 1380", "PostUp = $marker") to "script",
            config.replace("MTU = 1380", "Table = $marker") to "unsupported",
            config.replace("MTU = 1380", "$marker = value") to "unsupported",
            config.replace("MTU = 1380", "MTU = 1500") to "MTU",
            config.replace("$privateKey # trailing comment", marker) to "PrivateKey",
            config.replace("search.example, 10.1.0.1, fd00:1::53", "search.example") to "numeric DNS",
            config.replace("vpn.example:51820", "2001:db8::1:51820") to "Endpoint",
            config + "\n[Peer]\nPublicKey = $marker" to "one [Peer]",
            config + "\nPublicKey = $marker" to "duplicate",
        )
        for ((text, expected) in cases) {
            val error = assertThrows(WireGuardImport.Failure::class.java) { WireGuardImport.parse(text) }
            val message = error.message.orEmpty()
            assertTrue("Expected a helpful, sanitized error", message.contains(expected, ignoreCase = true))
            assertFalse(message.contains(marker) || message.contains(privateKey) || message.contains(psk))
        }
        val exit = WireGuardImport.parse(config)
        for ((name, suffix, cidr) in listOf(
            Triple("deny", "test.example", ""),
            Triple("bad\"]", "test.example", ""),
            Triple("home", "bad\"suffix", ""),
            Triple("home", "", "10.1.0.1/99"),
            Triple("home", "", ""),
        )) assertThrows(WireGuardImport.Failure::class.java) { exit.appendTo(Profile.DEFAULT, name, suffix, cidr) }
    }

    @Test fun profileEditorSuppressesOutboundTextActionsAndLearning() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        instrumentation.runOnMainSync {
            val editor = PrivateProfileEditor(instrumentation.targetContext)
            editor.setText("synthetic profile fixture")
            editor.selectAll()
            for (action in listOf(android.R.id.copy, android.R.id.cut, android.R.id.shareText)) {
                assertTrue(editor.onTextContextMenuItem(action))
                assertEquals("synthetic profile fixture", editor.text.toString())
            }
            assertFalse(editor.isSaveEnabled)
            assertEquals(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS, editor.importantForAutofill)
            assertEquals(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS, editor.importantForContentCapture)
            assertTrue(editor.imeOptions and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING != 0)
        }
    }
}
