package app.routeproxy

import android.app.Service
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.util.AtomicFile
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class AlwaysOnTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Suppress("DEPRECATION")
    @Test fun onlyAndroidCanStartExportedAlwaysOnService() {
        val service = context.packageManager.getServiceInfo(
            ComponentName(context, ProxyVpnService::class.java), PackageManager.GET_META_DATA)
        assertTrue(service.exported)
        assertEquals("android.permission.BIND_VPN_SERVICE", service.permission)
        assertTrue(checkNotNull(service.metaData).getBoolean("android.net.VpnService.SUPPORTS_ALWAYS_ON"))
        assertFalse(service.directBootAware)
    }

    @Test fun systemManagedVpnHasNoManualDisconnect() {
        assertFalse(RoutingStatus(active = true, alwaysOn = true).canStop)
        assertTrue(RoutingStatus(active = true).canStop)
        assertFalse(RoutingStatus().canStop)
        assertFalse(RoutingStatus(title = "Stopping", active = true).canStop)
    }

    @Test fun offlineWaitsForCallbackAndOnlineRetriesAreBounded() {
        val retry = VpnRetries()
        repeat(8) { assertNull(retry.nextDelay(online = false)) }
        assertEquals(listOf(5000L, 10000L, 20000L, 40000L), List(4) { retry.nextDelay(online = true) })
        assertNull(retry.nextDelay(online = true))
        retry.reset()
        assertEquals(5000L, checkNotNull(retry.nextDelay(online = true)))
    }

    @Test fun systemAndStickyStartsRestoreWithoutConsumingAnotherMode() {
        val proxy = StartRequest(RoutingMode.PROXY, Profile.DEFAULT, true)
        val vpn = StartRequest(RoutingMode.VPN, Profile.DEFAULT, false)
        for (intent in listOf(null, Intent(), Intent(VpnService.SERVICE_INTERFACE))) {
            assertEquals(VpnCommand.RESTORE, vpnCommand(intent, null))
            assertEquals(VpnCommand.REJECT, vpnCommand(intent, proxy))
            assertEquals(VpnCommand.REJECT, vpnCommand(intent, vpn))
        }
        assertEquals(VpnCommand.USER, vpnCommand(Intent(START), vpn))
        assertEquals(VpnCommand.REJECT, vpnCommand(Intent(START), null))
        assertEquals(VpnCommand.REJECT, vpnCommand(Intent(START), proxy))
        assertEquals(VpnCommand.REJECT, vpnCommand(Intent("unknown"), vpn))
        assertEquals(VpnCommand.STOP, vpnCommand(Intent(STOP), vpn))
        assertEquals(Service.START_NOT_STICKY, VpnCommand.STOP.restart)
        assertEquals(Service.START_NOT_STICKY, VpnCommand.REJECT.restart)
        assertEquals(Service.START_STICKY, VpnCommand.RESTORE.restart)
        assertEquals(Service.START_STICKY, VpnCommand.USER.restart)
    }

    @Test fun onlyValidatedVpnProfilesRoundTripWithTheirExactDnsChoice() {
        Native.initialize(context)
        val file = File.createTempFile("vpn-test", ".bin", context.noBackupFilesDir)
        val store = VpnSnapshot(file)
        try {
            assertTrue(file.delete())
            assertThrows(Exception::class.java) { store.load() }
            for (synthetic in listOf(false, true)) {
                val text = "# ä · $synthetic\r\n" + Profile.DEFAULT + "\n# " + "x".repeat(70000)
                store.save(StartRequest(RoutingMode.VPN, text, synthetic))
                val otherVpn = Setup.privacy(Profile.DEFAULT, "eos", "private.test")
                for (invalid in listOf("not TOML", otherVpn, "", "x".repeat(262145))) {
                    assertThrows(Exception::class.java) { store.save(StartRequest(RoutingMode.VPN, invalid, !synthetic)) }
                }
                assertThrows(Exception::class.java) { store.save(StartRequest(RoutingMode.PROXY, Profile.DEFAULT, !synthetic)) }
                val restored = VpnSnapshot(file).load()
                assertEquals(RoutingMode.VPN, restored.mode)
                assertEquals(text, restored.text)
                assertEquals(synthetic, restored.synthetic)
                assertNull(restored.confirmedVpn)
            }
            val bytes = file.readBytes()
            file.writeBytes(bytes.clone().also { it[4] = 0 })
            assertThrows(Exception::class.java) { store.load() }
            file.writeBytes(bytes.copyOf(bytes.size - 1))
            assertThrows(Exception::class.java) { store.load() }
            bytes[bytes.lastIndex] = 'y'.code.toByte()
            file.writeBytes(bytes)
            assertThrows(Exception::class.java) { store.load() }
        } finally { AtomicFile(file).delete() }
    }
}
