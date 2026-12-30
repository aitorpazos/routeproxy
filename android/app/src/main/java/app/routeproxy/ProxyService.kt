package app.routeproxy

import android.app.Service
import android.content.Intent
import android.os.IBinder

class ProxyService : Service() {
    private val session by lazy { RoutingSession(this, RoutingMode.PROXY) }
    override fun onBind(intent: Intent?): IBinder? = null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        session.command(intent)
        return START_NOT_STICKY
    }
    override fun onDestroy() {
        session.destroy()
        super.onDestroy()
    }
}
