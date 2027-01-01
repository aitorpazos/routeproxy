package app.routeproxy

import android.app.Service
import android.content.Intent
import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor

internal enum class VpnCommand(val restart: Int) {
    USER(Service.START_STICKY), RESTORE(Service.START_STICKY),
    STOP(Service.START_NOT_STICKY), REJECT(Service.START_NOT_STICKY)
}

internal class VpnRetries {
    private var failures = 0
    fun reset() { failures = 0 }
    fun nextDelay(online: Boolean): Long? {
        if (!online || failures >= 4) return null
        return 5000L shl failures++
    }
}

// Android can send SERVICE_INTERFACE, an actionless intent or a null sticky restart.
// A lost UI request is not permission to substitute a different saved policy.
internal fun vpnCommand(intent: Intent?, pending: StartRequest?): VpnCommand = when (intent?.action) {
    STOP -> VpnCommand.STOP
    START -> if (pending?.mode == RoutingMode.VPN) VpnCommand.USER else VpnCommand.REJECT
    null, VpnService.SERVICE_INTERFACE -> if (pending == null) VpnCommand.RESTORE else VpnCommand.REJECT
    else -> VpnCommand.REJECT
}

class ProxyVpnService : VpnService() {
    private val session by lazy { RoutingSession(this, RoutingMode.VPN, ::establish, ::setUnderlyingNetwork) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return session.vpnStart(vpnCommand(intent, RoutingState.pending))
    }

    private fun establish(): ParcelFileDescriptor {
        // A lockdown VPN cannot use an excluded UID for egress. Do not start it.
        if (isLockdownEnabled) throw NativeFailure("Android lockdown requires a VPN compatible with blocked non-VPN traffic. RouteProxy cannot connect in this mode.")
        return Builder()
            .setSession("RouteProxy")
            .setConfigureIntent(routingActivity(this))
            .setMtu(1500)
            .setBlocking(false)
            .setMetered(false)
            .addAddress("10.87.0.2", 32)
            .addAddress("fd96:7270:6f75:7464::2", 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("10.87.0.1")
            .addDnsServer("fd96:7270:6f75:7464::1")
            // Encompasses all sockets in this UID, including Iroh and PAC/bootstrap.
            // Do not call allowBypass() or exempt any other package.
            .addDisallowedApplication(packageName)
            .establish() ?: throw NativeFailure("Android VPN consent is missing or was revoked.")
    }

    private fun setUnderlyingNetwork(network: Network?) {
        setUnderlyingNetworks(if (network == null) emptyArray() else arrayOf(network))
    }

    override fun onRevoke() { session.revoke() }
    override fun onDestroy() {
        session.destroy()
        super.onDestroy()
    }
}
