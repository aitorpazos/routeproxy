package app.routeproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkRequest
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors

internal enum class RoutingMode(val label: String) { PROXY("Explicit proxy"), VPN("Device VPN") }
internal class StartRequest(val mode: RoutingMode, val text: String, val synthetic: Boolean, var confirmedVpn: Network? = null)

internal fun activeVpn(context: Context): Network? {
    val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
    val active = cm.activeNetwork ?: return null
    return active.takeIf { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
}
internal data class RoutingStatus(val title: String = "Stopped", val detail: String = "No routing session is active.", val active: Boolean = false, val alwaysOn: Boolean = false) {
    val canStop get() = active && !alwaysOn && title != "Stopping"
}

internal const val START = "app.routeproxy.START"
internal const val STOP = "app.routeproxy.STOP"
private const val CHANNEL = "routing"
private const val NOTIFICATION = 11
private const val VPN_ERROR = 13

internal fun routingActivity(context: Context): PendingIntent = PendingIntent.getActivity(
    context, 10, Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
)

// Main-thread coordination only. Profiles are not sent in Intents or retained in service extras.
internal object RoutingState {
    var pending: StartRequest? = null
    var session: RoutingSession? = null
    var current = RoutingStatus()
        private set
    private val observers = mutableSetOf<(RoutingStatus) -> Unit>()

    fun update(next: RoutingStatus) {
        if (next != current) {
            current = next
            observers.toList().forEach { it(next) }
        }
    }

    fun observe(observer: (RoutingStatus) -> Unit) { observers.add(observer); observer(current) }
    fun remove(observer: (RoutingStatus) -> Unit) { observers.remove(observer) }
}

internal class RoutingSession(
    private val service: Service,
    private val mode: RoutingMode,
    private val establish: (() -> android.os.ParcelFileDescriptor)? = null,
    private val reportUnderlying: ((Network?) -> Unit)? = null,
) {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val notifications = checkNotNull(service.getSystemService(NotificationManager::class.java))
    private val connectivity = checkNotNull(service.getSystemService(ConnectivityManager::class.java))
    private var registered = false
    private var latestNetwork: Network? = null
    private var latestResolver = ""
    private var running = false
    private var reconnecting = false
    private var networkRevision = 0L
    private var retry = false
    private val retries = VpnRetries()
    private val snapshot by lazy { VpnSnapshot(service) }
    var vpnRequest: StartRequest? = null
        private set
    private var closing = false
    @Volatile private var canceled = false
    // Only the worker accesses these. Retain the original VPN descriptor even if
    // the Rust adapter fails so the OS does not silently remove routing.
    private var tun: android.os.ParcelFileDescriptor? = null
    private var nativeStarted = false
    private val underlying = linkedMapOf<Network, LinkProperties>()
    private val validated = mutableSetOf<Network>()
    // A VPN can appear as the default during setup. Never feed its virtual DNS
    // addresses back into the engine or select the VPN as its own upstream.
    private fun chooseUnderlying() {
        if (closing) return
        val preferred = connectivity.activeNetwork
        val selected = preferred?.takeIf { it in underlying }
            ?: latestNetwork?.takeIf { it in underlying }
            ?: underlying.keys.lastOrNull()
        val resolver = underlyingResolver(underlying[selected])
        if (selected == latestNetwork && resolver == latestResolver) return
        latestNetwork = selected
        latestResolver = resolver
        networkRevision++
        retries.reset()
        main.removeCallbacks(recover)
        if (running) main.postDelayed(recover, if (selected == null) 0L else 800L)
    }
    private var boundVpn: Network? = null
    private var companionName = ""
    private val vpnWatcher = object : ConnectivityManager.NetworkCallback() {
        override fun onLost(network: Network) { if (network == boundVpn) disconnected() }
        override fun onAvailable(network: Network) { if (network != boundVpn) disconnected() }
        private fun disconnected() {
            if (closing) return
            Native.externalNetwork(0)
            finish("The selected VPN changed. Reconnect it and confirm again.")
        }
    }
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onLost(network: Network) {
            validated.remove(network)
            underlying.remove(network)
            chooseUnderlying()
        }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            underlying[network] = properties
            chooseUnderlying()
        }
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (network in underlying) chooseUnderlying()
            // A captive portal can clear long after the retry budget expires,
            // without a new network handle or a change to the DNS addresses.
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                validated.remove(network)
            } else if (validated.add(network) && network == latestNetwork && !closing &&
                vpnRequest != null && RoutingState.current.title == "Routing degraded") {
                retries.reset()
                main.removeCallbacks(recover)
                main.postDelayed(recover, 800)
            }
        }
    }
    private val recover = Runnable { reconnect() }
    private val tick = Runnable { refresh() }

    fun vpnStart(command: VpnCommand): Int {
        if (command == VpnCommand.STOP && RoutingState.session === this && managed()) return Service.START_STICKY
        if (command == VpnCommand.STOP) {
            if (RoutingState.pending?.mode == mode) RoutingState.pending = null
            if (RoutingState.session === this) stop() else service.stopSelf()
            return command.restart
        }
        if (closing || canceled) return Service.START_NOT_STICKY
        if (RoutingState.session === this) return Service.START_STICKY
        if (command == VpnCommand.REJECT || RoutingState.session != null) {
            service.stopSelf()
            return Service.START_NOT_STICKY
        }
        val request = if (command == VpnCommand.USER) checkNotNull(RoutingState.pending) else null
        begin(request)
        return if (closing) Service.START_NOT_STICKY else command.restart
    }

    fun command(intent: Intent?) {
        if (intent?.action == STOP) {
            if (RoutingState.session === this) stop() else if (RoutingState.session == null) service.stopSelf()
            return
        }
        if (RoutingState.session === this) return
        val request = RoutingState.pending
        if (intent?.action != START || request == null || request.mode != mode || RoutingState.session != null) {
            service.stopSelf()
            return
        }
        begin(request)
    }

    private fun begin(request: StartRequest?) {
        RoutingState.pending = null
        RoutingState.session = this
        try {
            notifications.createNotificationChannel(NotificationChannel(CHANNEL, "Routing session", NotificationManager.IMPORTANCE_LOW))
            service.startForeground(NOTIFICATION, notification("Starting ${mode.label.lowercase()}"))
            publish("Starting ${mode.label.lowercase()}", "Checking profile and opening listeners…")
            if (mode == RoutingMode.VPN) notifications.cancel(VPN_ERROR)
            else companionName = Native.requireSuccess(Native.companionName(checkNotNull(request).text))
            if (companionName.isNotEmpty()) {
                val confirmed = request?.confirmedVpn
                if (confirmed == null || mode != RoutingMode.PROXY || activeVpn(service) != confirmed) {
                    finish("The confirmed VPN is not active. Reconnect and retry."); return
                }
                boundVpn = confirmed
                connectivity.registerDefaultNetworkCallback(vpnWatcher, main)
                Native.externalNetwork(confirmed.networkHandle)
            }
            // The initial default may itself be a VPN. For device routing, use
            // only LinkProperties delivered by the NOT_VPN callback below.
            if (mode == RoutingMode.PROXY) {
                latestNetwork = connectivity.activeNetwork
                latestResolver = underlyingResolver(latestNetwork?.let { connectivity.getLinkProperties(it) })
            }
            val requestNetwork = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            connectivity.registerNetworkCallback(requestNetwork, callback, main)
            registered = true
        } catch (_: Exception) {
            finish("Could not start the foreground service. Open the app and try again.")
            return
        }
        if (mode == RoutingMode.VPN) {
            prepareVpn(request)
            return
        }
        checkNotNull(request)
        val initialRevision = networkRevision
        val initialResolver = latestResolver
        worker.execute {
            val result = runCatching {
                Native.initialize(service)
                Native.requireSuccess(Native.start(request.text, Profile.dataDirectory(service), initialResolver, false))
                nativeStarted = true
                Native.requireSuccess(Native.status())
            }
            main.post {
                if (closing) return@post
                result.fold(onSuccess = {
                    running = true
                    runCatching { reportUnderlying?.invoke(latestNetwork) }
                    publish("${mode.label} running", it)
                    runCatching { notifications.notify(NOTIFICATION, notification("${mode.label} running")) }
                    if (networkRevision != initialRevision && latestNetwork != null) main.postDelayed(recover, 800)
                    main.postDelayed(tick, 1500)
                }, onFailure = { finish(safeError(it, "Could not start routing. Check the profile and try again.")) })
            }
        }
    }

    private fun prepareVpn(user: StartRequest?) {
        worker.execute {
            val result = runCatching {
                Native.initialize(service)
                val request = user ?: runCatching { snapshot.load() }.getOrElse {
                    throw NativeFailure("No usable saved VPN. Open RouteProxy, review the profile and start Device VPN.")
                }
                if (user != null) snapshot.validate(user)
                check(!canceled)
                // Capture before any PAC fetch or resolver lookup. Keep this fd
                // open while offline, including failures before Native.start.
                tun = checkNotNull(establish).invoke()
                check(!canceled)
                if (user != null) snapshot.save(user)
                request
            }
            main.post {
                if (closing) return@post
                result.fold(onSuccess = {
                    vpnRequest = it
                    running = true
                    reconnect()
                }, onFailure = {
                    finish(safeError(it, "Cannot prepare or save Device VPN. Review the profile and Android VPN settings."))
                })
            }
        }
    }

    private fun managed() = (service as? android.net.VpnService)?.isAlwaysOn == true

    private fun notification(title: String, alwaysOn: Boolean = managed()): Notification {
        val stop = PendingIntent.getService(service, 12,
            Intent(service, service.javaClass).setAction(STOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(service, CHANNEL).setSmallIcon(R.drawable.ic_route).setContentTitle("RouteProxy · $title")
            .setContentText(if (mode == RoutingMode.VPN) "Device IP traffic and routed DNS · Tap for details" else "Apps must explicitly use the local proxy")
            .setContentIntent(routingActivity(service)).setOngoing(true).setOnlyAlertOnce(true)
            .apply { if (!alwaysOn) addAction(Notification.Action.Builder(null, "Stop", stop).build()) }
            .build()
    }

    private fun publish(title: String, detail: String) {
        if (RoutingState.session !== this) return
        val alwaysOn = managed()
        if (mode == RoutingMode.VPN && (title != RoutingState.current.title || alwaysOn != RoutingState.current.alwaysOn)) {
            runCatching { notifications.notify(NOTIFICATION, notification(title, alwaysOn)) }
        }
        RoutingState.update(RoutingStatus(title, detail, true, alwaysOn))
    }

    private fun refresh() {
        if (!running || closing || reconnecting) return
        worker.execute {
            val status = runCatching { Native.requireSuccess(Native.status()) }
            main.post {
                if (closing || reconnecting) return@post
                status.fold(onSuccess = { publish("${mode.label} running", it) },
                    onFailure = { publish("Routing degraded", safeError(it, "Native status is unavailable.")) })
                main.postDelayed(tick, 1500)
            }
        }
    }

    fun reconnect() {
        if (!running || closing) return
        if (reconnecting) { retry = true; return }
        main.removeCallbacks(recover)
        reconnecting = true
        retry = false
        main.removeCallbacks(tick)
        val revision = networkRevision
        val resolver = latestResolver
        val vpn = vpnRequest
        val offline = vpn != null && latestNetwork == null
        publish("Reconnecting", "Reopening transports on the current network. No policy fallback is enabled.")
        runCatching { reportUnderlying?.invoke(latestNetwork) }
        worker.execute {
            val result = runCatching {
                check(!canceled)
                if (offline && nativeStarted) {
                    // No usable upstream. Do not fetch PAC or rebuild listeners
                    // with an empty resolver. Only Rust's duplicate fd closes.
                    Native.requireSuccess(Native.stop())
                    nativeStarted = false
                } else if (nativeStarted) {
                    Native.requireSuccess(Native.networkChanged(resolver))
                } else if (vpn != null && !offline) {
                    Native.requireSuccess(Native.start(vpn.text, Profile.dataDirectory(service), resolver, true))
                    nativeStarted = true
                    try {
                        check(!canceled)
                        Native.requireSuccess(Native.attachTun(checkNotNull(tun).fd, vpn.synthetic))
                    } catch (e: Throwable) {
                        Native.requireSuccess(Native.stop())
                        nativeStarted = false
                        throw e
                    }
                }
                Unit
            }
            main.post {
                if (closing) return@post
                reconnecting = false
                if (retry || revision != networkRevision) {
                    main.removeCallbacks(recover)
                    main.postDelayed(recover, 800)
                    return@post
                }
                if (result.isFailure) {
                    val reason = if (vpn != null && resolver.isEmpty()) "Check network access and configure explicit DNS for direct exits if system DNS is unavailable."
                        else safeError(result.exceptionOrNull(), "Could not reopen the transports.")
                    publish("Routing degraded", reason)
                    if (vpn != null) retries.nextDelay(!offline)?.let { main.postDelayed(recover, it) }
                    return@post
                }
                retries.reset()
                if (offline) {
                    publish("Waiting for network", "Device VPN is holding traffic. Routing resumes when a network is available.")
                    return@post
                }
                refresh()
            }
        }
    }

    fun reload(text: String, done: (String) -> Unit) {
        if (!running || closing || reconnecting) { done("Wait for the routing session to be ready."); return }
        val vpn = vpnRequest
        worker.execute {
            var applied = false
            val result = runCatching {
                if (canceled) throw NativeFailure("Routing is stopping.")
                if (Native.requireSuccess(Native.companionName(text)) != companionName) {
                    throw NativeFailure("Stop and restart to confirm a different VPN provider.")
                }
                Native.requireSuccess(Native.reload(text))
                applied = true
                if (vpn != null) {
                    val next = StartRequest(mode, text, vpn.synthetic)
                    main.post { if (!closing) vpnRequest = next }
                    snapshot.save(next)
                }
                Profile.save(service, text)
            }
            val message = if (result.isSuccess) "Profile applied and saved. Existing connections keep their previous route."
                else safeError(result.exceptionOrNull(), if (applied) "Profile applied but could not be saved for next start." else "Profile could not be applied.")
            main.post { done(message) }
        }
    }

    fun stop() {
        if (!managed()) finish(null)
    }
    fun revoke() {
        canceled = true
        main.post {
            if (RoutingState.session === this) finish("Android revoked VPN consent.")
            else service.stopSelf()
        }
    }
    fun destroy() {
        if (RoutingState.session === this) finish("The routing service closed.")
        else if (!closing) worker.shutdown()
    }

    private fun finish(message: String?) {
        if (closing) return
        closing = true
        canceled = true
        main.removeCallbacks(tick)
        main.removeCallbacks(recover)
        if (boundVpn != null) {
            Native.externalNetwork(0)
            runCatching { connectivity.unregisterNetworkCallback(vpnWatcher) }
            boundVpn = null
        }
        if (registered) runCatching { connectivity.unregisterNetworkCallback(callback) }
        if (RoutingState.session === this) publish("Stopping", "Closing local listeners and traffic flows…")
        worker.execute {
            if (nativeStarted) runCatching { Native.requireSuccess(Native.stop()) }
            nativeStarted = false
            runCatching { tun?.close() }
            tun = null
            main.post {
                if (RoutingState.session === this) {
                    RoutingState.session = null
                    RoutingState.update(RoutingStatus(if (message == null) "Stopped" else "Routing stopped", message ?: "No routing session is active."))
                }
                service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
                if (mode == RoutingMode.VPN && message != null) runCatching {
                    notifications.notify(VPN_ERROR, Notification.Builder(service, CHANNEL)
                        .setSmallIcon(R.drawable.ic_route).setContentTitle("RouteProxy · VPN not connected")
                        .setContentText("Open RouteProxy to check the profile and Android VPN settings.")
                        .setContentIntent(routingActivity(service)).setAutoCancel(true).build())
                }
                service.stopSelf()
            }
        }
        worker.shutdown()
    }
}

private fun underlyingResolver(properties: LinkProperties?): String {
    // Strict Android Private DNS must not be silently downgraded to ordinary DNS.
    if (properties == null || properties.privateDnsServerName != null) return ""
    return properties.dnsServers.firstOrNull {
        !it.isAnyLocalAddress && !it.isLinkLocalAddress && !it.isLoopbackAddress && !it.isMulticastAddress
    }?.hostAddress?.takeUnless { '%' in it }.orEmpty()
}

internal fun safeError(error: Throwable?, fallback: String): String = if (error is NativeFailure) error.message ?: fallback else fallback
