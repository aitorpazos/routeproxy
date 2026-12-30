package app.routeproxy

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.ServerSocket
import java.net.Socket
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

@RunWith(AndroidJUnit4::class)
class NativeContractTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun offlineValidationAndPreview() {
        Native.initialize(context)
        assertTrue(Native.validate(Profile.DEFAULT).contains("SOCKS5"))
        assertTrue(Native.preview(Profile.DEFAULT, "private.test").contains("local"))
        assertTrue(Native.preview(Profile.DEFAULT, "192.0.2.1").startsWith("!"))
        assertTrue(Native.validate(Profile.DEFAULT.replace("127.0.0.1", "0.0.0.0")).startsWith("!"))
        assertTrue(Native.validate(Profile.DEFAULT + "\n[peer]\nenabled = true\n").startsWith("!"))
        assertTrue(Native.validate("not TOML").startsWith("!"))
    }

    @Test fun nativeProxyConnectReloadAndRebind() {
        Native.initialize(context)
        val loop = InetAddress.getByName("127.0.0.1")
        val reservations = List(4) { ServerSocket(0, 1, loop) }
        val (socks, http, dns, pac) = reservations.map { it.localPort }
        reservations.forEach { it.close() }
        val profile = Profile.DEFAULT.replace(Regex("127\\.0\\.0\\.1:(1080|8080|1053|8090)")) {
            "127.0.0.1:" + mapOf("1080" to socks, "8080" to http, "1053" to dns, "8090" to pac).getValue(it.groupValues[1])
        }.replace("unknown_ip = \"deny\"", "unknown_ip = \"local\"")
        val directory = context.getDir("instrumentation-engine", 0).absolutePath
        val identity = Native.peerId(directory)
        assertFalse(identity, identity.startsWith("!"))
        assertEquals(identity, Native.peerId(directory))
        repeat(2) {
            assertEquals("", Native.start(profile, directory, "", false))
            try {
                assertTrue(Native.reload("invalid").startsWith("!"))
                ServerSocket(0, 1, loop).use { server ->
                    server.soTimeout = 5_000
                    val backend = thread(isDaemon = true) {
                        runCatching { server.accept().use { socket ->
                            socket.soTimeout = 5_000
                            if (socket.getInputStream().read() == 42) socket.getOutputStream().write(43)
                        } }
                    }
                    Socket(loop, socks).use { client ->
                        client.soTimeout = TimeUnit.SECONDS.toMillis(5).toInt()
                        val input = client.getInputStream()
                        val output = client.getOutputStream()
                        output.write(byteArrayOf(5, 1, 0))
                        assertArrayEquals(byteArrayOf(5, 0), input.readNBytes(2))
                        val port = server.localPort
                        output.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, (port shr 8).toByte(), port.toByte()))
                        assertArrayEquals(byteArrayOf(5, 0, 0), input.readNBytes(3))
                        val size = when (input.read()) { 1 -> 4; 4 -> 16; 3 -> input.read(); else -> error("SOCKS address") }
                        assertEquals(size + 2, input.readNBytes(size + 2).size)
                        output.write(42)
                        assertEquals(43, input.read())
                    }
                    backend.join(6_000)
                }
            } finally { Native.stop() }
        }
    }

    @Test fun failedTunAttachDoesNotClaimVpnIsRunning() {
        Native.initialize(context)
        // Negative fd is deliberately outside Android's descriptor namespace.
        assertTrue(Native.attachTun(-1, false).startsWith("!"))
    }
}
