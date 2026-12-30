package app.routeproxy

import android.content.Intent
import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor

class ProxyVpnService : VpnService() {
    private val session by lazy { RoutingSession(this, RoutingMode.VPN, ::establish, ::setUnderlyingNetwork) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        session.command(intent)
        return START_NOT_STICKY
    }

    private fun establish(): ParcelFileDescriptor {
        // A lockdown VPN cannot use an excluded UID for egress. Do not start it.
        if (isLockdownEnabled) throw NativeFailure("Turn off Android VPN lockdown before using RouteProxy VPN.")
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
        setUnderlyingNetworks(network?.let { arrayOf(it) })
    }

    override fun onRevoke() { session.revoke() }
    override fun onDestroy() {
        session.destroy()
        super.onDestroy()
    }
}
