package app.routeproxy

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.ServerSocket
import kotlin.concurrent.thread

@RunWith(AndroidJUnit4::class)
class SetupTest {
    @Test fun torRoutesOnlySelectedDomainsAndUsesRemoteDns() {
        Native.initialize(InstrumentationRegistry.getInstrumentation().targetContext)
        for (provider in listOf(Provider.ORBOT)) {
            val t = Setup.local(Profile.DEFAULT, provider, "private", "example.org", "9050")
            assertFalse(Native.validate(t).startsWith("!"))
            assertEquals("private", Native.preview(t, "git.example.org"))
            assertEquals("local", Native.preview(t, "notexample.org"))
            assertTrue(t.contains("127.0.0.1:9050"))
            assertTrue(t.contains("dns = \"https://"))
        }
        val privacy=Setup.privacy(Profile.DEFAULT,"eos","private.test")
        assertEquals("eos",Native.companionName(privacy))
        assertEquals("eos",Native.preview(privacy,"www.private.test"))
        assertTrue(Native.validate(Setup.mesh(privacy,Provider.TAILSCALE,"ts","100.90.10.2")).startsWith("!"))
        for (bad in listOf("evil\"", "a\n[[rules]]", "", "192.0.2.1")) {
            assertThrows(IllegalArgumentException::class.java) { Setup.local(Profile.DEFAULT,Provider.ORBOT,"tor",bad,"9050") }
        }
    }
    @Test fun meshRoutesRequireAnExternalVpnAndCannotBeMistakenForWireguard() {
        Native.initialize(InstrumentationRegistry.getInstrumentation().targetContext)
        for (provider in listOf(Provider.TAILSCALE,Provider.ZEROTIER)) {
            val text=Setup.mesh(Profile.DEFAULT,provider,"mesh","10.42.0.0/16")
            assertTrue(text.contains("android_vpn"))
            assertEquals("mesh",Native.preview(text,"10.42.5.1"))
            assertTrue(Native.preview(text,"10.43.5.1").startsWith("!"))
            assertTrue(Native.start(text,Profile.dataDirectory(InstrumentationRegistry.getInstrumentation().targetContext),"",true).startsWith("!"))
            assertThrows(IllegalArgumentException::class.java){ Setup.mesh(Profile.DEFAULT,provider,"mesh","0.0.0.0/0") }
        }
    }
    @Test fun socksHandshakeIsNotJustAnOpenPort() {
        for (ok in listOf(true,false)) ServerSocket(0,1,java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            val t=thread {server.accept().use {s->s.getInputStream().readNBytes(3);s.getOutputStream().write(byteArrayOf(5,if(ok) 0 else -1))}}
            assertEquals(ok,Setup.probe(server.localPort));t.join(3000)
        }
    }
}
