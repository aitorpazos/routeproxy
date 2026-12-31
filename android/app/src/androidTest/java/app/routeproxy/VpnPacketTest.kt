package app.routeproxy

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileDescriptor
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import kotlin.concurrent.thread

@RunWith(AndroidJUnit4::class)
class VpnPacketTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val loop = InetAddress.getByName("127.0.0.1")
    private val expected = byteArrayOf(192.toByte(), 0, 2, 9)

    @Test fun routedDnsRealAndVirtualAnswersOverPacketAdapter() {
        Native.initialize(context)
        ServerSocket(0, 1, loop).use { resolver ->
            resolver.soTimeout = 12_000
            val received = mutableListOf<String>()
            val backend = thread(isDaemon = true) {
                runCatching {
                    repeat(5) {
                        resolver.accept().use { socket ->
                            socket.soTimeout = 4_000
                            val input = DataInputStream(socket.getInputStream())
                            val request = ByteArray(input.readUnsignedShort()).also { input.readFully(it) }
                            val name = readName(request, 12)
                            synchronized(received) { received.add(name) }
                            val reply = if (name == "absent.test") nxdomain(request) else answer(request)
                            DataOutputStream(socket.getOutputStream()).apply {
                                writeShort(reply.size)
                                write(reply)
                                flush()
                            }
                        }
                    }
                }
            }
            val reservations = List(4) { ServerSocket(0, 1, loop) }
            val mapping = listOf("1080", "8080", "1053", "8090").zip(reservations.map { it.localPort }).toMap()
            reservations.forEach { it.close() }
            val profile = Profile.DEFAULT.replace(Regex("127\\.0\\.0\\.1:(1080|8080|1053|8090)")) {
                "127.0.0.1:${mapping.getValue(it.groupValues[1])}"
            }.replace("dns = \"system\"", "dns = \"tcp://127.0.0.1:${resolver.localPort}\"")
            val torProfile = Setup.tor(profile, "eos_tor", DomainRule.create("*.onion", "", false), "9050")
            val dir = context.getDir("vpn-packet-tests", 0).absolutePath
            for (synthetic in listOf(false, true)) {
                assertEquals("", Native.start(torProfile, dir, "", true))
                try {
                    assertTrue(Native.attachTun(-1, synthetic).startsWith("!"))
                    val test = FileDescriptor()
                    val adapter = FileDescriptor()
                    Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, test, adapter)
                    try {
                        ParcelFileDescriptor.dup(adapter).use {
                            assertEquals("", Native.attachTun(it.fd, synthetic))
                        }
                        val onion = udpQuery(test, "fixture.onion", 900)
                        if (synthetic) {
                            assertEquals(0, onion[3].toInt() and 15)
                            assertEquals(198, onion[onion.size - 4].toInt() and 255)
                        } else assertEquals(3, onion[3].toInt() and 15)
                        val a = udpQuery(test, "first.test", 901)
                        val b = udpQuery(test, "second.test", 902)
                        if (synthetic) {
                            assertEquals(198, a[a.size - 4].toInt() and 255)
                            assertTrue((a[a.size - 3].toInt() and 255) in 18..19)
                            assertFalse(a.takeLast(4) == b.takeLast(4))
                            val nx = udpQuery(test, "absent.test", 903)
                            assertEquals(3, nx[3].toInt() and 15)
                        } else {
                            assertArrayEquals(expected, a.takeLast(4).toByteArray())
                            assertArrayEquals(expected, b.takeLast(4).toByteArray())
                        }
                        assertTrue(Native.status().contains("DNS queries:"))
                    } finally {
                        Os.close(test)
                        Os.close(adapter)
                    }
                } finally { assertEquals("", Native.stop()) }
            }
            backend.join(2_000)
            assertEquals(listOf("first.test", "second.test", "first.test", "second.test", "absent.test"), synchronized(received) { received.toList() })
        }
    }

    private fun udpQuery(fd: FileDescriptor, name: String, id: Int): ByteArray {
        val dns = ByteArrayOutputStream().also { bytes ->
            DataOutputStream(bytes).use { out ->
                out.writeShort(id)
                out.writeShort(0x0100)
                out.writeShort(1)
                repeat(3) { out.writeShort(0) }
                name.split('.').forEach { label -> out.writeByte(label.length); out.writeBytes(label) }
                out.writeByte(0)
                out.writeShort(1)
                out.writeShort(1)
            }
        }.toByteArray()
        val packet = ByteBuffer.allocate(28 + dns.size).apply {
            put(0x45); put(0); putShort(capacity().toShort()); putShort(id.toShort()); putShort(0x4000)
            put(64); put(17); putShort(0)
            put(byteArrayOf(10, 87, 0, 2)); put(byteArrayOf(10, 87, 0, 1))
            putShort(40000.toShort()); putShort(53); putShort((dns.size + 8).toShort()); putShort(0)
            put(dns)
        }
        var sum = (0 until 20 step 2).sumOf { packet.getShort(it).toInt() and 0xffff }
        while (sum > 0xffff) sum = (sum and 0xffff) + (sum ushr 16)
        packet.putShort(10, sum.inv().toShort())
        assertEquals(packet.capacity(), Os.write(fd, packet.array(), 0, packet.capacity()))
        val poll = StructPollfd().apply { this.fd = fd; events = OsConstants.POLLIN.toShort() }
        assertEquals("TUN returned no DNS response for $name", 1, Os.poll(arrayOf(poll), 9_000))
        val reply = ByteArray(1500)
        val count = Os.read(fd, reply, 0, reply.size)
        assertTrue(count >= 40)
        val header = (reply[0].toInt() and 15) * 4
        assertEquals(17, reply[9].toInt())
        assertArrayEquals(byteArrayOf(10, 87, 0, 1), reply.copyOfRange(12, 16))
        assertEquals(53, ByteBuffer.wrap(reply).getShort(header).toInt())
        val result = reply.copyOfRange(header + 8, count)
        assertEquals(id, ByteBuffer.wrap(result).getShort(0).toInt())
        return result
    }

    private fun nxdomain(request: ByteArray) = request.clone().also { reply ->
        reply[2] = 0x81.toByte(); reply[3] = 0x83.toByte()
    }

    private fun answer(request: ByteArray) = request.clone().also { reply ->
        reply[2] = 0x81.toByte(); reply[3] = 0x80.toByte(); reply[7] = 1
    } + byteArrayOf(0xc0.toByte(), 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4) + expected

    private fun readName(packet: ByteArray, offset: Int): String {
        var pos = offset
        val labels = mutableListOf<String>()
        while (packet[pos].toInt() != 0) {
            val size = packet[pos++].toInt() and 255
            labels.add(String(packet, pos, size, Charsets.US_ASCII))
            pos += size
        }
        return labels.joinToString(".")
    }
}
