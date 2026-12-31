package app.routeproxy

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val background = Color.rgb(12, 21, 33)
    private val panel = Color.rgb(25, 39, 55)
    private val primary = Color.rgb(117, 230, 202)
    private val ink = Color.rgb(235, 243, 250)
    private val muted = Color.rgb(179, 197, 215)
    private lateinit var screen: LinearLayout
    private lateinit var status: TextView
    private lateinit var statusDetail: TextView
    private lateinit var message: TextView
    private lateinit var proxyMode: RadioButton
    private lateinit var vpnMode: RadioButton
    private lateinit var realDns: RadioButton
    private lateinit var virtualDns: RadioButton
    private lateinit var dnsModes: RadioGroup
    private lateinit var modeDetail: TextView
    private lateinit var editor: EditText
    private lateinit var wireGuardMessage: TextView
    private lateinit var host: EditText
    private lateinit var start: Button
    private lateinit var stop: Button
    private lateinit var reconnect: Button
    private lateinit var apply: Button
    private var guidedProvider: Provider? = null
    private var vpnConsentRequest: StartRequest? = null
    private val observer: (RoutingStatus) -> Unit = ::renderState

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        guidedProvider = Provider.entries.find { it.name == savedInstanceState?.getString("setup") }
        // Profile TOML may contain private endpoints and keys. Do not retain it in screenshots,
        // the Recents preview, saved view state, or an Intent.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setDecorFitsSystemWindows(false)
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.TRANSPARENT
        val scroll = ScrollView(this).apply { isFillViewport = true; setBackgroundColor(this@MainActivity.background) }
        screen = stack().apply { setPadding(dp(20), dp(18), dp(20), dp(30)); isFocusableInTouchMode = true }
        scroll.addView(screen)
        setContentView(scroll)
        scroll.setOnApplyWindowInsetsListener { view, insets ->
            val padding = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
            view.setPadding(padding.left, padding.top, padding.right, padding.bottom)
            insets
        }
        val header = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        header.addView(ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, LinearLayout.LayoutParams(dp(54), dp(54)).apply { marginEnd = dp(12) })
        header.addView(stack().apply {
            addView(label("ROUTING CONTROL", 12, primary, true).apply { letterSpacing = 0.18f })
            addView(label("RouteProxy", 34, ink, true))
        }, LinearLayout.LayoutParams(0, -2, 1f))
        screen.addView(header)
        screen.addView(label("One policy for connections, DNS and paired exits.", 16, muted))

        val state = card()
        status = label("Stopped", 23, primary, true)
        statusDetail = label("", 14, ink).apply { setTextIsSelectable(true); typeface = Typeface.MONOSPACE }
        status.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        state.addView(status)
        state.addView(statusDetail)
        val actions = row(state)
        start = button(actions, "Start", accent = true) { prepareStart() }
        stop = button(actions, "Stop") { RoutingState.session?.stop() }
        reconnect = button(state, "Retry network") { RoutingState.session?.reconnect() }

        val setup = card("Guided setup")
        setup.addView(label("Add Tor, a private network or a WireGuard provider without writing TOML.", 14, muted))
        button(setup, "Choose a provider", accent = true) { providers() }
        val mode = card("Routing mode")
        val modes = RadioGroup(this)
        proxyMode = option("Explicit proxy")
        vpnMode = option("Device VPN")
        modes.addView(proxyMode)
        modes.addView(vpnMode)
        vpnMode.isChecked = savedInstanceState?.getBoolean("vpn") == true
        if (!vpnMode.isChecked) proxyMode.isChecked = true
        mode.addView(modes)
        modeDetail = label("", 14, muted)
        mode.addView(modeDetail)
        dnsModes = RadioGroup(this)
        virtualDns = option("Virtual DNS addresses · keep hostnames")
        realDns = option("Real DNS answers · route IPs by policy")
        dnsModes.addView(virtualDns)
        dnsModes.addView(realDns)
        realDns.isChecked = savedInstanceState?.getBoolean("real") == true
        if (!realDns.isChecked) virtualDns.isChecked = true
        mode.addView(dnsModes)
        modes.setOnCheckedChangeListener { _, _ -> explainMode() }
        explainMode()
        message = label("", 15, primary).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        mode.addView(message)

        val config = card("Profile")
        config.addView(label("TOML · validate offline, then save or apply. PAC feeds are loaded at start or apply.", 14, muted))
        editor = PrivateProfileEditor(this).apply {
            hint = "Profile TOML"
            setTextColor(ink)
            setHintTextColor(muted)
            textSize = 15f
            filters = arrayOf(InputFilter.LengthFilter(256 * 1024))
            gravity = Gravity.TOP or Gravity.START
            minLines = 10
            maxLines = 16
            typeface = Typeface.MONOSPACE
            setHorizontallyScrolling(false)
            setOnTouchListener { view, event ->
                if (view.isFocused && (view.canScrollVertically(-1) || view.canScrollVertically(1))) {
                    view.parent.requestDisallowInterceptTouchEvent(event.actionMasked != 1 && event.actionMasked != 3)
                }
                false
            }
        }
        config.addView(editor)
        val configActions = row(config)
        button(configActions, "Import TOML") { openDocument(102) }
        button(configActions, "Validate") { inspect(false) }
        button(configActions, "Save") { inspect(true) }
        wireGuardMessage = label("", 14, primary).apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
        }
        button(config, "Import WireGuard .conf") { openDocument(104, ::wireGuardNote) }
        config.addView(wireGuardMessage)
        apply = button(config, "Apply to live session") {
            RoutingState.session?.reload(editor.text.toString()) { if (!isDestroyed) note(it) }
        }

        val route = card("Route preview")
        route.addView(label("Offline preview. Imported PAC rules may require a live snapshot.", 14, muted))
        host = field("Destination hostname or IP", max = 253)
        route.addView(host)
        button(route, "Preview route") {
            val text = editor.text.toString()
            val target = host.text.toString().trim()
            if (target.isBlank()) note("Enter a hostname or IP first.")
            else backgroundWork("Preview unavailable.", { Native.requireSuccess(Native.preview(text, target)) }) {
                note("Offline route: $it")
            }
        }

        val pair = card("Trusted exits")
        pair.addView(label("Verify the other endpoint’s full public ID out of band. Give your ID to the exit operator, who must allowlist it. This phone does not serve as an exit.", 14, muted))
        val pairing = row(pair)
        button(pairing, "My peer ID") { showPeer() }
        button(pairing, "Pair an exit") { pairExit() }
        editor.setText(runCatching { Profile.load(this) }.getOrElse { note("Saved profile could not be opened."); Profile.DEFAULT })
        screen.requestFocus()
    }

    override fun onStart() {
        super.onStart()
        RoutingState.observe(observer)
    }

    override fun onStop() {
        RoutingState.remove(observer)
        super.onStop()
    }

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("setup", guidedProvider?.name)
        outState.putBoolean("vpn", vpnMode.isChecked)
        outState.putBoolean("real", realDns.isChecked)
        super.onSaveInstanceState(outState)
    }

    private fun renderState(state: RoutingStatus) {
        status.text = state.title
        statusDetail.text = state.detail
        val busy = state.active || RoutingState.pending != null || vpnConsentRequest != null
        start.isEnabled = !busy
        stop.isEnabled = state.active && state.title != "Stopping"
        reconnect.visibility = if (state.title == "Routing degraded") View.VISIBLE else View.GONE
        apply.isEnabled = state.title.endsWith(" running")
        listOf(proxyMode, vpnMode, realDns, virtualDns).forEach { it.isEnabled = !busy }
    }

    private fun explainMode() {
        dnsModes.visibility = if (vpnMode.isChecked) View.VISIBLE else View.GONE
        modeDetail.text = if (vpnMode.isChecked) {
            "Requires Android consent. Routes TCP and system DNS for other apps. Other UDP is blocked, including QUIC. For split DNS, turn off strict Private DNS and app-specific secure DNS."
        } else {
            "Configure an app to use HTTP, SOCKS5 (remote DNS) or the PAC URL shown when running. The rest of the phone is unchanged. Loopback listeners are not app-private."
        }
    }

    private fun prepareStart() {
        if (RoutingState.session != null || RoutingState.pending != null || vpnConsentRequest != null) return
        val req = StartRequest(if (vpnMode.isChecked) RoutingMode.VPN else RoutingMode.PROXY, editor.text.toString(), virtualDns.isChecked)
        backgroundWork("Invalid profile.", {
            Native.requireSuccess(Native.validate(req.text))
            Native.requireSuccess(Native.companionName(req.text))
        }) { companion ->
            if (RoutingState.session != null || RoutingState.pending != null || vpnConsentRequest != null || isFinishing) return@backgroundWork
            if (companion.isNotEmpty()) {
                val provider = Provider.entries.first { it.id == companion }
                if (req.mode == RoutingMode.VPN) { note("Use Explicit proxy. Device VPN would replace ${provider.title}."); return@backgroundWork }
                val network = activeVpn(this)
                if (network == null) { note("Connect ${provider.title} and include RouteProxy, then press Start."); return@backgroundWork }
                AlertDialog.Builder(this).setTitle("Confirm ${provider.title}")
                    .setMessage("Android reports an active VPN but cannot confirm the provider here. Verify it is ${provider.title} and permits the selected IP ranges. Stop if unsure.")
                    .setNegativeButton("Cancel", null).setPositiveButton("Use this VPN") { _, _ ->
                        if (network == activeVpn(this) && RoutingState.session == null && RoutingState.pending == null) {
                            req.confirmedVpn = network; launch(req)
                        } else note("Network changed. Please start again.")
                    }.show()
            } else if (req.mode != RoutingMode.VPN) launch(req)
            else try {
                val consent = VpnService.prepare(this)
                if (consent == null) launch(req)
                else {
                    vpnConsentRequest = req
                    renderState(RoutingState.current)
                    @Suppress("DEPRECATION")
                    startActivityForResult(consent, 101)
                }
            } catch (_: Exception) {
                vpnConsentRequest = null
                renderState(RoutingState.current)
                note("Cannot request Android VPN consent.")
            }
        }
    }

    private fun launch(request: StartRequest) {
        if (RoutingState.session != null || RoutingState.pending != null) return
        RoutingState.pending = request
        try {
            val target = if (request.mode == RoutingMode.VPN) ProxyVpnService::class.java else ProxyService::class.java
            startForegroundService(Intent(this, target).setAction(START))
            note("Starting with the current editor contents. Use Save to keep them for next time.")
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                && !getPreferences(MODE_PRIVATE).getBoolean("notification-prompted", false)) {
                getPreferences(MODE_PRIVATE).edit().putBoolean("notification-prompted", true).apply()
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 103)
            }
        } catch (_: Exception) {
            RoutingState.pending = null
            note("Android could not launch the service. Start it with RouteProxy visible.")
        }
        renderState(RoutingState.current)
    }

    private fun openDocument(requestCode: Int, failed: (String) -> Unit = ::note) {
        val select = Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE)
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(select, requestCode)
        } catch (_: Exception) { failed("No Android document picker is available.") }
    }

    @Deprecated("Uses Android's built-in Activity result dispatch")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            101 -> {
                val request = vpnConsentRequest
                vpnConsentRequest = null
                if (resultCode == RESULT_OK && request != null) launch(request)
                else note(if (resultCode == RESULT_OK) "Consent granted. Press Start to open the current profile." else "VPN consent was not granted.")
                renderState(RoutingState.current)
            }
            102 -> if (resultCode == RESULT_OK) data?.data?.let { uri ->
                backgroundWork("Could not read the file. Use a UTF-8 TOML file up to 256 KiB.", { Profile.import(this, uri) }) {
                    editor.setText(it)
                    note("Imported into the editor. Validate and save to keep this profile.")
                }
            }
            105 -> {
                val provider = guidedProvider ?: Provider.CUSTOM
                guidedProvider = null
                val uri = data?.data
                if (resultCode != RESULT_OK || uri == null) guide(provider)
                else backgroundWork("Cannot read the selected configuration.", {
                    WireGuardImport.parse(Profile.import(this, uri))
                }, failed = { guide(provider, (it as? WireGuardImport.Failure)?.message ?: "Choose a readable UTF-8 .conf, not a ZIP.") }) {
                    configure(provider, it)
                }
            }
            104 -> if (resultCode == RESULT_OK) data?.data?.let { uri ->
                val fallback = "Could not read the file. Use a UTF-8 WireGuard .conf up to 256 KiB."
                backgroundWork(fallback, { WireGuardImport.parse(Profile.import(this, uri)) }, failed = {
                    wireGuardNote((it as? WireGuardImport.Failure)?.message ?: fallback)
                }, done = ::mapWireGuardExit)
            }
        }
    }

    private fun step(title: String, subtitle: String, setup: (LinearLayout, AlertDialog) -> Unit) {
        val body = stack().apply {
            setPadding(dp(20), dp(12), dp(20), dp(18))
            addView(label(subtitle, 13, primary, true).apply { isAccessibilityHeading = true })
        }
        val dialog = AlertDialog.Builder(this).setTitle(title)
            .setView(ScrollView(this).apply { addView(body) }).setNegativeButton("Cancel", null).create()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setup(body, dialog)
        dialog.show()
    }

    private fun providers() = step("Choose a provider", "1 of 3   •   CONNECTION") { body, dialog ->
        for (p in Provider.entries) {
            val group = when (p) {
                Provider.ORBOT -> "Tor privacy"
                Provider.TAILSCALE -> "Private networks · external app"
                Provider.MULLVAD -> "WireGuard · import a file"
                else -> null
            }
            if (group != null) body.addView(label(group, 15, muted, true).apply { setPadding(0, dp(16), 0, dp(4)) })
            button(body, p.title) { dialog.dismiss(); guide(p) }
        }
    }

    private fun guide(p: Provider, error: String? = null) {
        step(p.title, "2 of 3   •   PREPARE") { body, dialog ->
            body.addView(label(p.guide, 16, ink))
            val advice = when {
                p.external -> "Explicit proxy only. Android must show this VPN as active for RouteProxy. You will confirm it at start. Only one external VPN provider can be active."
                p == Provider.ORBOT -> "Use Explicit proxy and hostname-aware clients. The check tests the SOCKS5 handshake only, not anonymity or Tor connectivity. Do not select Orbot for capture in a second VPN."
                else -> "Use a single-peer file with a numeric DNS server included in AllowedIPs. The file contains private keys. It stays on this device."
            }
            body.addView(label(advice, 14, muted))
            if (error != null) body.addView(label(error, 15, Color.rgb(255,182,155)))
            button(body, "Open provider guide ↗") {
                runCatching { startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(p.help))) }
                    .onFailure { body.addView(label("No browser available.",14,muted)) }
            }
            val file = !p.tor && !p.mesh
            button(body, if (file) "Choose .conf file" else "Configure route", true) {
                dialog.dismiss()
                if (file) {
                    guidedProvider = p
                    openDocument(105) { guidedProvider = null; guide(p,it) }
                } else configure(p, null)
            }
            button(body, "Back to providers") { dialog.dismiss(); providers() }
        }
    }

    private fun configure(p: Provider, wg: WireGuardImport?) {
        step(p.title, "3 of 3   •   ROUTE") { body, dialog ->
            fun input(caption: String, placeholder: String, initial: String = ""): EditText {
                val field = field(placeholder, 255).apply { id = View.generateViewId(); setText(initial) }
                body.addView(label(caption, 14, muted, true).apply { labelFor = field.id })
                body.addView(field)
                return field
            }
            val id = input("Exit name", "Choose a unique name", p.id)
            val destination = if (p.mesh) input("Device IP or network CIDR", if (p==Provider.TAILSCALE) "100.80.20.5" else "10.20.0.5")
                else input("Domain and subdomains", "example.org")
            val port = if (p==Provider.ORBOT) input("Local SOCKS5 port", "From Orbot", "9050").apply { inputType=InputType.TYPE_CLASS_NUMBER } else null
            val detail = when {
                p.mesh -> "TCP by IP only. Use the remote device’s address, not your phone’s. No MagicDNS, network ID or account key is required."
                p.tor -> "Use a public domain. Raw DNS uses Cloudflare DoH through this route. This wizard does not configure onion services."
                else -> "Enter a domain to route through this tunnel. Other domains keep their existing routes."
            }
            body.addView(label(detail,14,muted))
            val feedback = label("",15,primary).apply { accessibilityLiveRegion=View.ACCESSIBILITY_LIVE_REGION_POLITE }
            body.addView(feedback)
            fun showError(message:String) { feedback.text=message;feedback.announceForAccessibility(message) }
            if (port != null) button(body,"Check SOCKS5 listener") {
                val n=runCatching { Setup.port(port.text.toString()) }.getOrNull()
                if(n==null) showError("Use a port between 1 and 65535.") else {
                    feedback.text="Checking 127.0.0.1:$n…"
                    backgroundWork("Check failed.", { Setup.probe(n) }) { ok ->
                        if(dialog.isShowing) showError(if(ok) "SOCKS5 answered on port $n. Confirm Orbot is connected." else "No SOCKS5 reply on $n. Start Orbot and check the port.")
                    }
                }
            }
            val review=button(body,"Review route",true) {}
            review.setOnClickListener {
                val current=editor.text.toString()
                val name=id.text.toString().trim()
                val dest=destination.text.toString().trim()
                val target=dest.substringBefore('/')
                val candidate=try {
                    Setup.name(name)
                    if (!p.mesh) {
                        val domain=Setup.suffix(dest)
                        require(!p.tor || (domain!="onion" && !domain.endsWith(".onion"))) { "Choose a public domain, not an onion service." }
                    }
                    when {
                        p.mesh -> Setup.mesh(current,p,name,dest)
                        p==Provider.ORBOT -> Setup.local(current,p,name,dest,port!!.text.toString())
                        p==Provider.EOS -> Setup.privacy(current,name,dest)
                        else -> checkNotNull(wg).appendTo(current,name,dest,"")
                    }
                } catch (e:IllegalArgumentException) { showError(e.message ?: "Check your route.");return@setOnClickListener }
                review.isEnabled=false
                feedback.text="Validating locally…"
                backgroundWork("Profile rejected.", {
                    Native.requireSuccess(Native.validate(candidate))
                    Native.preview(candidate,if (p.mesh) target else Setup.suffix(dest))
                }, failed={
                    review.isEnabled=true
                    showError("Check for a duplicate name, a conflicting VPN, a port loop or invalid settings in your current profile.")
                }) { route ->
                    review.isEnabled=true
                    if(!dialog.isShowing) return@backgroundWork
                    if(route!=name) {
                        showError(if(route.startsWith("!")) "Cannot confirm the route offline. Check for an earlier deny rule or required PAC feeds." else "An earlier rule routes this destination to $route. Choose another destination or edit the rule order.")
                        return@backgroundWork
                    }
                    val mode=if (p.external || p==Provider.ORBOT) "Explicit proxy" else "Current routing mode"
                    val check=if(p.external) "\n\n" + if(activeVpn(this)==null) "No external VPN detected yet. Connect ${p.title} before starting." else "VPN detected. Verify the provider at start." else ""
                    AlertDialog.Builder(this).setTitle("Review ${p.title}")
                        .setMessage("$dest → $name\n$mode\n\nAdds a rule after your current rules. Other traffic is unchanged by this rule. This only edits the profile; save it or apply it separately.$check")
                        .setNegativeButton("Edit",null).setPositiveButton("Add to editor") { _, _ ->
                            if(editor.text.toString()!=current) { showError("Profile changed. Review again.");return@setPositiveButton }
                            editor.setText(candidate)
                            if ((p.external || p==Provider.ORBOT) && proxyMode.isEnabled) proxyMode.isChecked=true
                            dialog.dismiss()
                            note("Added $name. Save the profile, then ${if(p.external || p==Provider.ORBOT) "start in Explicit proxy mode" else "start or apply"}.")
                            message.requestRectangleOnScreen(android.graphics.Rect(0,0,message.width,message.height))
                        }.show()
                }
            }
            button(body,"Back to instructions") { dialog.dismiss();guide(p) }
        }
    }

    private fun mapWireGuardExit(exit: WireGuardImport) {
        wireGuardMessage.visibility = View.GONE
        val name = field("Exit name, e.g. home", 64)
        val suffix = field("DNS suffix, e.g. home.test", 255)
        val cidrs = field("Destination CIDRs, e.g. 10.1.0.0/16", 2048, multi = true).apply { maxLines = 3 }
        val feedback = label("", 14, primary).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        val content = ScrollView(this).apply {
            addView(stack().apply {
                setPadding(dp(24), dp(8), dp(24), dp(8))
                addView(label("Adds a profile exit without switching routing mode or starting a VPN. The first numeric DNS server is used. Enter a DNS suffix, comma-separated IP ranges, or both. New rules go after existing local rules; the first matching rule wins.", 14, muted))
                addView(name)
                addView(suffix)
                addView(cidrs)
                addView(feedback)
            })
        }
        val dialog = AlertDialog.Builder(this).setTitle("Add WireGuard exit").setView(content)
            .setNegativeButton("Cancel", null).setPositiveButton("Validate and add", null).create()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog.setOnShowListener {
            val add = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            add.setOnClickListener {
                val current = editor.text.toString()
                val candidate = try {
                    exit.appendTo(current, name.text.toString(), suffix.text.toString(), cidrs.text.toString())
                } catch (e: WireGuardImport.Failure) {
                    feedback.text = e.message
                    return@setOnClickListener
                }
                val fallback = "Could not validate the combined profile. Use an unused exit name and a distinct WireGuard key pair. Check the current TOML and make sure AllowedIPs covers the DNS server."
                add.isEnabled = false
                listOf(name, suffix, cidrs).forEach { it.isEnabled = false }
                feedback.text = "Validating offline…"
                fun retry(message: String) {
                    if (!dialog.isShowing) return
                    feedback.text = message
                    add.isEnabled = true
                    listOf(name, suffix, cidrs).forEach { it.isEnabled = true }
                }
                backgroundWork(fallback, { check(!Native.validate(candidate).startsWith("!")) }, failed = { retry(fallback) }) {
                    if (!dialog.isShowing) return@backgroundWork
                    if (editor.text.toString() != current) {
                        retry("The editor changed. Validate again to add this exit to the current profile.")
                        return@backgroundWork
                    }
                    editor.setText(candidate)
                    dialog.dismiss()
                    wireGuardNote("WireGuard exit added and validated offline. Import another file to add another exit. Save or apply when ready.")
                }
            }
        }
        dialog.show()
    }

    private fun wireGuardNote(text: String) {
        wireGuardMessage.visibility = View.VISIBLE
        wireGuardMessage.text = text
    }

    private fun inspect(save: Boolean) {
        val text = editor.text.toString()
        backgroundWork(if (save) "Could not save this profile." else "Could not validate this profile.", {
            val result = Native.requireSuccess(Native.validate(text))
            if (save) Profile.save(this, text)
            result
        }) { note(if (save) "Saved. Start or apply to use this profile." else "Valid offline · HTTP, SOCKS5, DNS and PAC listeners configured.") }
    }

    private fun showPeer() {
        backgroundWork("Could not read this installation’s public ID.", { Native.requireSuccess(Native.peerId(Profile.dataDirectory(this))) }) { id ->
            val view = label(id, 17, ink).apply { setPadding(dp(24), dp(12), dp(24), dp(12)); setTextIsSelectable(true) }
            AlertDialog.Builder(this).setTitle("Your public endpoint ID").setView(view)
                .setPositiveButton("Copy") { _, _ ->
                    getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("RouteProxy public peer ID", id))
                }.setNegativeButton("Close", null).show()
        }
    }

    private fun pairExit() {
        val content = stack().apply { setPadding(dp(24), dp(8), dp(24), dp(8)) }
        val id = field("Verified public endpoint ID", 64)
        val suffix = field("DNS suffix, e.g. home.test", 253)
        content.addView(label("The new rule is appended after existing local rules. Configure a reachable [peer.direct] address or approved relay in the profile; the public ID alone cannot locate a peer.", 14, muted))
        content.addView(id)
        content.addView(suffix)
        val dialog = AlertDialog.Builder(this).setTitle("Pair trusted exit").setView(content)
            .setNegativeButton("Cancel", null).setPositiveButton("Add to profile", null).create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val parsed = runCatching { Profile.withPairedExit(editor.text.toString(), id.text.toString().trim(), suffix.text.toString().trim()) }
                parsed.fold(onSuccess = {
                    editor.setText(it)
                    note("Exit and suffix rule added. Validate the edited profile, then save or apply.")
                    dialog.dismiss()
                }, onFailure = { suffix.error = "Enter a lowercase DNS suffix and a verified 64-digit lowercase hexadecimal endpoint ID." })
            }
        }
        dialog.show()
    }

    private fun <T> backgroundWork(
        fallback: String,
        work: () -> T,
        failed: (Throwable) -> Unit = { note(safeError(it, fallback)) },
        done: (T) -> Unit,
    ) {
        worker.execute {
            val result = runCatching { Native.initialize(this); work() }
            runOnUiThread {
                if (!isDestroyed && !isFinishing) result.fold(done, failed)
            }
        }
    }

    private fun note(text: String) { message.text = text; message.announceForAccessibility(text) }
    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
    private fun stack() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    private fun label(value: String, size: Int, tint: Int, bold: Boolean = false) = TextView(this).apply {
        text = value; textSize = size.toFloat(); setTextColor(tint); setPadding(0, dp(4), 0, dp(4))
        if (bold) setTypeface(typeface, Typeface.BOLD)
    }
    private fun card(title: String? = null) = stack().apply {
        background = GradientDrawable().apply { setColor(panel); cornerRadius = dp(18).toFloat() }
        setPadding(dp(15), dp(12), dp(15), dp(13))
        screen.addView(this, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(15) })
        if (title != null) addView(label(title, 21, ink, true).apply { isAccessibilityHeading = true })
    }
    private fun row(parent: LinearLayout) = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL; parent.addView(this) }
    private fun button(parent: LinearLayout, title: String, accent: Boolean = false, click: () -> Unit) = Button(this).apply {
        text = title; isAllCaps = false
        if (accent) { backgroundTintList = ColorStateList.valueOf(primary); setTextColor(backgroundColor()) }
        setOnClickListener { click() }
        val horizontal = parent.orientation == LinearLayout.HORIZONTAL
        parent.addView(this, LinearLayout.LayoutParams(if (horizontal) 0 else -1, -2, if (horizontal) 1f else 0f))
    }
    private fun backgroundColor() = background
    private fun option(title: String) = RadioButton(this).apply {
        id = View.generateViewId(); text = title; setTextColor(ink)
    }
    private fun field(placeholder: String, max: Int, multi: Boolean = false) = EditText(this).apply {
        hint = placeholder; setTextColor(ink); setHintTextColor(muted); textSize = 15f; isSaveEnabled = false
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
            (if (multi) InputType.TYPE_TEXT_FLAG_MULTI_LINE else InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
        filters = arrayOf(InputFilter.LengthFilter(max)); gravity = Gravity.TOP or Gravity.START
        imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
    }
}
