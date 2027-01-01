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
import java.io.FileDescriptor
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer

@RunWith(AndroidJUnit4::class)
class VpnDatagramTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private fun packet(port: Int, protocol: Int = 17): ByteArray {
        val packet = ByteBuffer.allocate(32).apply {
            put(0x45);put(0);putShort(32);putShort(2);putShort(0x4000)
            put(64);put(protocol.toByte());putShort(0)
            put(byteArrayOf(10,87,0,2));put(byteArrayOf(127,0,0,1))
            putShort(32456);putShort(port.toShort());putShort(12);putShort(0);putInt(0x12345678)
        }
        var sum = (0 until 20 step 2).sumOf { packet.getShort(it).toInt() and 0xffff }
        while (sum>65535) sum=(sum and 65535)+(sum ushr 16)
        packet.putShort(10,sum.inv().toShort())
        return packet.array()
    }
    @Test fun udpThroughTunNoFallbackAndNoExternalDns() {
        Native.initialize(context)
        val profile = Profile.DEFAULT.replace("unknown_ip = \"deny\"", "unknown_ip = \"local\"")
        val dir=context.getDir("vpn-udp-fixture",0).absolutePath
        assertEquals("",Native.start(profile,dir,"10.0.2.3",true))
        val test=FileDescriptor();val device=FileDescriptor()
        Os.socketpair(OsConstants.AF_UNIX,OsConstants.SOCK_DGRAM,0,test,device)
        try {
            ParcelFileDescriptor.dup(device).use { assertEquals("", Native.attachTun(it.fd,false)) }
            DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { origin ->
                origin.soTimeout=4000
                val packet=packet(origin.localPort)
                repeat(2) {
                    Os.write(test,packet,0,packet.size)
                    val d=DatagramPacket(ByteArray(64),64);origin.receive(d)
                    assertEquals(4,d.length);assertEquals(0x12345678,ByteBuffer.wrap(d.data).int)
                    origin.send(d)
                    val poll=StructPollfd().apply {fd=test;events=OsConstants.POLLIN.toShort()}
                    assertEquals(1,Os.poll(arrayOf(poll),4000))
                    val reply=ByteArray(1500);assertEquals(32,Os.read(test,reply,0,reply.size))
                    assertEquals(17,reply[9].toInt());assertEquals(32456,ByteBuffer.wrap(reply).getShort(22).toInt())
                    assertEquals(0x12345678,ByteBuffer.wrap(reply).getInt(28))
                }
                assertEquals("",Native.reload(Profile.DEFAULT))
                Thread.sleep(150)
                for (p in listOf(packet,packet(53),packet(853),packet(origin.localPort,253))) Os.write(test,p,0,p.size)
                origin.soTimeout=600
                assertThrows(java.net.SocketTimeoutException::class.java){origin.receive(DatagramPacket(ByteArray(64),64))}
                assertTrue(Native.status().contains("UDP flows:"))
            }
        } finally {Os.close(test);Os.close(device);Native.stop()}
    }
}
