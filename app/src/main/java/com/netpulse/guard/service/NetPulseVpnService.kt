package com.netpulse.guard.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.service.quicksettings.TileService
import android.util.Log
import com.netpulse.guard.MainActivity
import com.netpulse.guard.NetPulseApp
import com.netpulse.guard.R
import com.netpulse.guard.data.HostsParser
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.BreakageAlertItem
import com.netpulse.guard.model.FirewallMode
import com.netpulse.guard.model.NetworkKind
import com.netpulse.guard.model.NetworkSnapshot
import com.netpulse.guard.model.UpstreamDnsMode
import com.netpulse.guard.monitor.ActivityStateMonitor
import com.netpulse.guard.monitor.NetworkStateMonitor
import com.netpulse.guard.monitor.ScreenStateMonitor
import com.netpulse.guard.monitor.UsageStatsHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap

class NetPulseVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var drainJob: Job? = null
    private var networkMonitor: NetworkStateMonitor? = null
    private var screenMonitor: ScreenStateMonitor? = null
    private var activityMonitor: ActivityStateMonitor? = null
    private var pkgReceiverRegistered = false
    private lateinit var cm: ConnectivityManager
    private lateinit var app: NetPulseApp

    private val eventBuffer: ByteBuffer =
        ByteBuffer.allocateDirect(NativeEngine.EVENT_RECORD_SIZE * 256).order(ByteOrder.nativeOrder())
    private val alertBuffer: ByteBuffer =
        ByteBuffer.allocateDirect(NativeEngine.ALERT_RECORD_SIZE * 32).order(ByteOrder.nativeOrder())
    private val statsArray = LongArray(16)

    // Short-lived (proto:localPort -> (uid, tsMs)) cache for ultra-fast UDP/QUIC socket races
    private val recentLocalPortUid = ConcurrentHashMap<Int, Pair<Int, Long>>()

    @Volatile
    private var running = false
    @Volatile
    private var activeNetKind = NetworkKind.OFFLINE

    private val packageAddedReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_PACKAGE_ADDED) {
                serviceScope.launch {
                    val count = app.appInfos.applySmartCriticalAutoProtection(app.prefs, forceScanAll = true)
                    if (count > 0 && running) {
                        val total = app.blocklists.loadIntoNativeEngine()
                        app.controller.onRulesReloaded(total)
                    }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        app = application as NetPulseApp
        cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        createNotificationChannels()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            val notif = buildNotification(app.prefs.settings.value.engineMode, 0L)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notif)
            }
            Log.i(TAG, "Foreground service entered (specialUse)")
        } catch (t: Throwable) {
            Log.e(TAG, "Failed to enter foreground state: ${t.javaClass.simpleName}", t)
            stopSelf()
            return START_NOT_STICKY
        }

        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RESTART -> {
                stopTunnel(clearPref = false)
                startTunnel()
                return START_STICKY
            }
            ACTION_RELOAD_RULES -> {
                if (running) {
                    if (app.prefs.settings.value.engineMode == FirewallMode.LITE_BLACKHOLE) {
                        stopTunnel(clearPref = false)
                        startTunnel()
                    } else {
                        serviceScope.launch {
                            val total = app.blocklists.loadIntoNativeEngine()
                            app.controller.onRulesReloaded(total)
                            pushLiveConfig()
                        }
                    }
                }
                return START_STICKY
            }
            ACTION_UPDATE_APP_RULES -> {
                if (running) {
                    if (app.prefs.settings.value.engineMode == FirewallMode.LITE_BLACKHOLE) {
                        stopTunnel(clearPref = false)
                        startTunnel()
                    } else {
                        pushLiveAppRules()
                    }
                }
                return START_STICKY
            }
            else -> {
                startTunnel()
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN revoked by system")
        stopTunnel()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel(clearPref = false)
        serviceScope.cancel()
        super.onDestroy()
    }

    fun protectSocket(fd: Int): Boolean = protect(fd)

    fun lookupOwnerUid(
        proto: Int,
        isIpv6: Int,
        srcPort: Int,
        dstPort: Int,
        srcHi: Long,
        srcLo: Long,
        dstHi: Long,
        dstLo: Long
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return -1

        val srcBytes = normalizeSocketBytes(isIpv6 != 0, srcHi, srcLo)
        val dstBytes = normalizeSocketBytes(isIpv6 != 0, dstHi, dstLo)
        val key = (proto shl 16) or (srcPort and 0xFFFF)
        val now = System.currentTimeMillis()

        val resolved = try {
            val srcAddr = InetAddress.getByAddress(srcBytes)
            val dstAddr = InetAddress.getByAddress(dstBytes)
            cm.getConnectionOwnerUid(
                proto,
                InetSocketAddress(srcAddr, srcPort),
                InetSocketAddress(dstAddr, dstPort)
            )
        } catch (_: Throwable) {
            -1
        }

        if (resolved >= 0) {
            recentLocalPortUid[key] = Pair(resolved, now)
            return resolved
        }

        recentLocalPortUid[key]?.let { (uid, ts) ->
            if (now - ts <= 15_000L) return uid
            recentLocalPortUid.remove(key)
        }
        return -1
    }

    private fun startTunnel() {
        if (running) return
        if (!NativeEngine.ensureLoaded()) {
            Log.e(TAG, "Native library failed to load")
            stopTunnel()
            stopSelf()
            return
        }
        NativeEngine.ensureBrainMapped(this)

        val settings = app.prefs.settings.value
        val builder = Builder()
            .setSession("NetPulse Guard v2")
            .setMtu(1500)
            .addAddress(TUN_IPV4, 32)
            .addDnsServer(VIRTUAL_DNS_IPV4)

        when (settings.engineMode) {
            FirewallMode.FULL_FIREWALL -> {
                builder.addRoute("0.0.0.0", 0)
                runCatching {
                    builder.addAddress(TUN_IPV6, 128)
                    builder.addRoute("::", 0)
                }.onFailure {
                    Log.w(TAG, "IPv6 TUN route unavailable on this ROM: ${it.message}")
                }
                // Critical self-loop protection + Transparent banking/UPI/critical apps
                runCatching { builder.addDisallowedApplication(packageName) }
                val allAppsByUid = app.appInfos.getInstalledApps().groupBy { it.uid }
                val now = System.currentTimeMillis()
                val breakGlassUids = app.prefs.breakGlass.value
                    .filter { it.expiresAtMs > now && it.domain.isEmpty() && it.uid >= 0 }
                    .map { it.uid }.toSet()
                for ((uid, flags) in app.prefs.appRules.value) {
                    if (flags.bypassVpn || uid in breakGlassUids) {
                        allAppsByUid[uid]?.forEach { info ->
                            if (info.packageName != packageName) {
                                runCatching { builder.addDisallowedApplication(info.packageName) }
                            }
                        }
                    }
                }
            }

            FirewallMode.ECO_DNS_ONLY -> {
                builder.addRoute(VIRTUAL_DNS_IPV4, 32)
                runCatching { builder.addDisallowedApplication(packageName) }
            }

            FirewallMode.LITE_BLACKHOLE -> {
                val allAppsByUid = app.appInfos.getInstalledApps().groupBy { it.uid }
                val netSnap = networkMonitor?.snapshot?.value ?: NetworkStateMonitor(this).refresh()
                val isCell = netSnap.kind == NetworkKind.CELLULAR
                val isWifi = netSnap.kind == NetworkKind.WIFI
                val blockedPkgs = mutableListOf<String>()

                for ((uid, flags) in app.prefs.appRules.value) {
                    if (flags.bypassVpn) continue
                    val shouldBlock = flags.offlineJail || (isWifi && flags.blockWifi) || (isCell && flags.blockCellular)
                    if (shouldBlock) {
                        allAppsByUid[uid]?.forEach { info ->
                            if (info.packageName != packageName) blockedPkgs.add(info.packageName)
                        }
                    }
                }

                if (blockedPkgs.isEmpty()) {
                    builder.addRoute(DUMMY_BLACKHOLE_IPV4, 32)
                    runCatching { builder.addAllowedApplication(packageName) }
                } else {
                    builder.addRoute("0.0.0.0", 0)
                    runCatching {
                        builder.addAddress(TUN_IPV6, 128)
                        builder.addRoute("::", 0)
                    }
                    blockedPkgs.distinct().forEach { pkg ->
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            }
        }

        val pfd = try {
            builder.establish()
        } catch (t: Throwable) {
            Log.e(TAG, "Failed to establish TUN interface", t)
            null
        }
        if (pfd == null) {
            stopTunnel()
            stopSelf()
            return
        }

        tunInterface = pfd
        app.prefs.wasFirewallEnabled = true

        if (!pkgReceiverRegistered) {
            val f = IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply { addDataScheme("package") }
            runCatching { registerReceiver(packageAddedReceiver, f) }
            pkgReceiverRegistered = true
        }

        networkMonitor = NetworkStateMonitor(this) { snap ->
            app.controller.updateNetworkSnapshot(snap)
            snap.underlyingNetwork?.let { physNet ->
                runCatching { setUnderlyingNetworks(arrayOf(physNet)) }
            }
            val prevKind = activeNetKind
            activeNetKind = snap.kind
            pushNetworkState(snap)
            if (running && app.prefs.settings.value.engineMode == FirewallMode.LITE_BLACKHOLE &&
                prevKind != NetworkKind.OFFLINE && snap.kind != NetworkKind.OFFLINE && prevKind != snap.kind
            ) {
                serviceScope.launch {
                    stopTunnel(clearPref = false)
                    startTunnel()
                }
            }
        }.also { it.start() }

        activityMonitor = ActivityStateMonitor(this) { mediaActive, mediaUid, callActive, callUid ->
            if (running) {
                NativeEngine.nativeSetActivityState(mediaActive, mediaUid, callActive, callUid)
            }
        }.also { it.start() }

        screenMonitor = ScreenStateMonitor(
            context = this,
            sleepShieldEnabledProvider = { app.prefs.settings.value.sleepShieldEnabled },
            graceSecondsProvider = { app.prefs.settings.value.sleepShieldGraceSec },
            onStateChanged = { screenOff, sleepActive ->
                app.controller.isScreenInteractive = !screenOff
                activityMonitor?.refreshNow()
                if (running) {
                    NativeEngine.nativeSetScreenState(screenOff, sleepActive)
                }
            }
        ).also { it.start() }

        serviceScope.launch {
            val loaded = app.blocklists.loadIntoNativeEngine()
            app.controller.onRulesReloaded(loaded)
            pushLiveConfig()
            networkMonitor?.snapshot?.value?.let { snap ->
                snap.underlyingNetwork?.let { runCatching { setUnderlyingNetworks(arrayOf(it)) } }
                activeNetKind = snap.kind
                pushNetworkState(snap)
            }
            screenMonitor?.let {
                app.controller.isScreenInteractive = !it.isScreenOff.value
                NativeEngine.nativeSetScreenState(it.isScreenOff.value, it.sleepShieldActive.value)
            }
            activityMonitor?.refreshNow()

            val ok = NativeEngine.nativeStart(
                pfd.fd,
                settings.engineMode.code,
                Process.myUid(),
                this@NetPulseVpnService
            )
            if (!ok) {
                Log.e(TAG, "nativeStart returned false")
                stopTunnel()
                stopSelf()
                return@launch
            }
            running = true
            app.controller.setRunningState(true)
            refreshQuickSettingsTile()
            startDrainLoop()
        }
    }

    private fun stopTunnel(clearPref: Boolean = true) {
        running = false
        drainJob?.cancel()
        drainJob = null

        networkMonitor?.stop()
        networkMonitor = null
        screenMonitor?.stop()
        screenMonitor = null
        activityMonitor?.stop()
        activityMonitor = null
        if (pkgReceiverRegistered) {
            runCatching { unregisterReceiver(packageAddedReceiver) }
            pkgReceiverRegistered = false
        }

        if (NativeEngine.ensureLoaded()) {
            NativeEngine.nativeStop()
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        recentLocalPortUid.clear()

        if (clearPref) {
            app.prefs.wasFirewallEnabled = false
        }
        app.controller.setRunningState(false)
        refreshQuickSettingsTile()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        } else {
            @Suppress("DEPRECATION")
            runCatching { stopForeground(true) }
        }
    }

    private fun startDrainLoop() {
        drainJob?.cancel()
        drainJob = serviceScope.launch {
            var tick = 0
            var lastFgPollMs = 0L
            while (isActive && running) {
                val activeUi = app.controller.isUiVisible && app.controller.isScreenInteractive
                val screenOn = app.controller.isScreenInteractive
                delay(if (activeUi) 750L else if (screenOn) 1500L else 5000L)

                // Track foreground UID every 2s *only while screen is ON* for Breakage Detector
                val nowMs = System.currentTimeMillis()
                if (screenOn && nowMs - lastFgPollMs >= 2000L) {
                    lastFgPollMs = nowMs
                    val fgPkg = UsageStatsHelper.queryForegroundPackage(this@NetPulseVpnService)
                    if (fgPkg != null) {
                        val fgUid = app.appInfos.getInstalledApps().firstOrNull { it.packageName == fgPkg }?.uid ?: -1
                        if (fgUid >= 10000) {
                            NativeEngine.nativeSetForegroundUid(fgUid)
                            app.controller.setActiveForegroundUid(fgUid)
                        }
                    }
                }

                // Check 10-min Break-Glass auto-reverts
                if (app.prefs.purgeExpiredBreakGlass()) {
                    val total = app.blocklists.loadIntoNativeEngine()
                    app.controller.onRulesReloaded(total)
                }

                // Drain flow events
                val count = NativeEngine.nativeDrainEventsInto(eventBuffer)
                if (count > 0) {
                    val events = NativeEngine.decodeEventBuffer(eventBuffer, count) { uid ->
                        app.appInfos.resolveUid(uid)
                    }
                    // Fallback foreground UID when Usage Access isn't granted
                    if (screenOn && !UsageStatsHelper.hasUsageAccess(this@NetPulseVpnService)) {
                        events.lastOrNull { it.uid >= 10000 }?.let { ev ->
                            NativeEngine.nativeSetForegroundUid(ev.uid)
                            app.controller.setActiveForegroundUid(ev.uid)
                        }
                    }
                    app.radarDb.insertBatchAndPrune(events, app.prefs.settings.value.retentionHours)
                    app.controller.notifyNewEvents(events)
                }

                // Drain Breakage & Anomaly alerts
                val alertCount = NativeEngine.nativeDrainAlertsInto(alertBuffer)
                if (alertCount > 0) {
                    val alerts = NativeEngine.decodeAlertBuffer(alertBuffer, alertCount) { uid ->
                        app.appInfos.resolveUid(uid)
                    }
                    app.controller.onNewAlerts(alerts)
                    for (a in alerts) {
                        postAlertNotification(a)
                    }
                }

                NativeEngine.nativeGetStats(statsArray)
                app.controller.updateEngineStats(statsArray)

                if (++tick % 12 == 0) {
                    recentLocalPortUid.entries.removeIf { nowMs - it.value.second > 20_000L }
                    val blocked = statsArray[5]
                    val nm = getSystemService(NotificationManager::class.java)
                    nm.notify(NOTIF_ID, buildNotification(app.prefs.settings.value.engineMode, blocked))
                }
            }
        }
    }

    private fun postAlertNotification(alert: BreakageAlertItem) {
        val nm = getSystemService(NotificationManager::class.java)
        val notifId = 2000 + (alert.uid and 0x3FF)

        if (alert.kind == NativeEngine.ALERT_RETRY_STORM || alert.kind == NativeEngine.ALERT_ZERO_PAYLOAD_STALL) {
            val allow10Intent = Intent(this, RepairActionReceiver::class.java).apply {
                action = RepairActionReceiver.ACTION_ALLOW_10M
                putExtra(RepairActionReceiver.EXTRA_UID, alert.uid)
                putExtra(RepairActionReceiver.EXTRA_DOMAIN, alert.domain)
                putExtra(RepairActionReceiver.EXTRA_PACKAGE, alert.packageName)
                putExtra(RepairActionReceiver.EXTRA_NOTIF_ID, notifId)
            }
            val permIntent = Intent(this, RepairActionReceiver::class.java).apply {
                action = RepairActionReceiver.ACTION_FIX_PERMANENT
                putExtra(RepairActionReceiver.EXTRA_UID, alert.uid)
                putExtra(RepairActionReceiver.EXTRA_DOMAIN, alert.domain)
                putExtra(RepairActionReceiver.EXTRA_PACKAGE, alert.packageName)
                putExtra(RepairActionReceiver.EXTRA_NOTIF_ID, notifId)
            }
            val pi10 = PendingIntent.getBroadcast(
                this, notifId * 2, allow10Intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val piPerm = PendingIntent.getBroadcast(
                this, notifId * 2 + 1, permIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val detail = if (alert.kind == NativeEngine.ALERT_RETRY_STORM) {
                "Blocked ${alert.domain} (${alert.metric} retries)."
            } else {
                "Blocked ${alert.domain} (low data stall)."
            }
            val n = Notification.Builder(this, REPAIR_CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_shield_tile)
                .setContentTitle("Is ${alert.appName} stuck?")
                .setContentText(detail)
                .setAutoCancel(true)
                .addAction(Notification.Action.Builder(null, "Allow 10m (Test Fix)", pi10).build())
                .addAction(Notification.Action.Builder(null, "Fix Permanently", piPerm).build())
                .build()
            runCatching { nm.notify(notifId, n) }
        } else if (alert.kind == NativeEngine.ALERT_HIGH_UPLOAD_ANOMALY) {
            val blockBgIntent = Intent(this, RepairActionReceiver::class.java).apply {
                action = RepairActionReceiver.ACTION_BLOCK_BG_NOW
                putExtra(RepairActionReceiver.EXTRA_UID, alert.uid)
                putExtra(RepairActionReceiver.EXTRA_DOMAIN, alert.domain)
                putExtra(RepairActionReceiver.EXTRA_PACKAGE, alert.packageName)
                putExtra(RepairActionReceiver.EXTRA_NOTIF_ID, notifId)
            }
            val piBlock = PendingIntent.getBroadcast(
                this, notifId * 3, blockBgIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val n = Notification.Builder(this, REPAIR_CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_shield_tile)
                .setContentTitle("High BG Upload: ${alert.appName}")
                .setContentText("Uploaded ${alert.metric} KB while screen was locked.")
                .setAutoCancel(true)
                .addAction(Notification.Action.Builder(null, "Block Background Now", piBlock).build())
                .build()
            runCatching { nm.notify(notifId, n) }
        }
    }

    private fun pushLiveConfig() {
        val s = app.prefs.settings.value
        NativeEngine.nativeSetConfig(
            s.blockQuic,
            s.suppressIpv6Aaaa,
            s.strictDnsGuard,
            s.dnsBlockMode.code,
            s.shieldMask
        )
        screenMonitor?.refreshPolicy()
    }

    private fun pushLiveAppRules() {
        val merged = app.prefs.appRules.value.toMutableMap()
        val now = System.currentTimeMillis()
        for (bg in app.prefs.breakGlass.value) {
            if (bg.expiresAtMs > now && bg.domain.isEmpty() && bg.uid >= 0) {
                val cur = merged[bg.uid] ?: com.netpulse.guard.model.AppRuleFlags()
                merged[bg.uid] = cur.copy(bypassVpn = true)
            }
        }
        val uids = IntArray(merged.size)
        val flags = ByteArray(merged.size)
        var i = 0
        for ((uid, f) in merged) {
            uids[i] = uid
            flags[i] = f.toBitmask()
            i++
        }
        NativeEngine.nativeUpdateAppRulesLive(uids, flags)
    }

    private fun pushNetworkState(snap: NetworkSnapshot) {
        val s = app.prefs.settings.value
        val v4 = when (s.upstreamDnsMode) {
            UpstreamDnsMode.SYSTEM -> snap.systemDnsV4.firstOrNull { HostsParser.parseIpv4OrIpv6(it) != null } ?: "1.1.1.1"
            UpstreamDnsMode.CLOUDFLARE -> "1.1.1.1"
            UpstreamDnsMode.QUAD9 -> "9.9.9.9"
            UpstreamDnsMode.CUSTOM -> HostsParser.parseIpv4OrIpv6(s.customUpstreamDns)?.takeIf { !it.contains(':') } ?: "9.9.9.9"
        }
        val v6 = when (s.upstreamDnsMode) {
            UpstreamDnsMode.SYSTEM -> snap.systemDnsV6.firstOrNull() ?: ""
            UpstreamDnsMode.CLOUDFLARE -> "2606:4700:4700::1111"
            UpstreamDnsMode.QUAD9 -> "2620:fe::fe"
            UpstreamDnsMode.CUSTOM -> HostsParser.parseIpv4OrIpv6(s.customUpstreamDns)?.takeIf { it.contains(':') } ?: ""
        }
        NativeEngine.nativeSetNetworkState(snap.kind.code, v4, v6)
    }

    private fun refreshQuickSettingsTile() {
        runCatching {
            TileService.requestListeningState(
                this,
                ComponentName(this, NetPulseTileService::class.java)
            )
        }
    }

    private fun createNotificationChannels() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.notif_channel_name), NotificationManager.IMPORTANCE_LOW).apply {
                description = getString(R.string.notif_channel_desc)
                setShowBadge(false)
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(REPAIR_CHANNEL_ID, "Self-Healing & Alerts", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Silent repair prompts and background upload alerts"
                setShowBadge(false)
            }
        )
    }

    private fun buildNotification(mode: FirewallMode, blockedSession: Long): Notification {
        val openPi = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val repairPi = PendingIntent.getActivity(
            this, 2,
            Intent(this, MainActivity::class.java).apply { putExtra(MainActivity.EXTRA_OPEN_REPAIR, true) },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopPi = PendingIntent.getService(
            this, 1,
            Intent(this, NetPulseVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_tile)
            .setContentTitle("NetPulse Guard v2 · ${mode.label}")
            .setContentText("Context-aware firewall · $blockedSession blocked this session")
            .setContentIntent(openPi)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Fix App", repairPi).build())
            .addAction(Notification.Action.Builder(null, "Stop", stopPi).build())
            .build()
    }

    companion object {
        private const val TAG = "NetPulseVpnService"
        private const val CHANNEL_ID = "netpulse_firewall"
        private const val REPAIR_CHANNEL_ID = "netpulse_repair"
        private const val NOTIF_ID = 1001
        private const val TUN_IPV4 = "10.111.222.1"
        private const val VIRTUAL_DNS_IPV4 = "10.111.222.2"
        private const val DUMMY_BLACKHOLE_IPV4 = "10.111.222.254"
        private const val TUN_IPV6 = "fd00:111:222::1"
        private const val IPPROTO_TCP = 6
        private const val IPPROTO_UDP = 17

        const val ACTION_START = "com.netpulse.guard.action.START"
        const val ACTION_STOP = "com.netpulse.guard.action.STOP"
        const val ACTION_RESTART = "com.netpulse.guard.action.RESTART"
        const val ACTION_RELOAD_RULES = "com.netpulse.guard.action.RELOAD_RULES"
        const val ACTION_UPDATE_APP_RULES = "com.netpulse.guard.action.UPDATE_APP_RULES"

        fun sendAction(context: Context, action: String) {
            val intent = Intent(context, NetPulseVpnService::class.java).apply { this.action = action }
            if (action == ACTION_STOP) {
                context.startService(intent)
            } else {
                context.startForegroundService(intent)
            }
        }

        internal fun normalizeSocketBytes(isIpv6: Boolean, hi: Long, lo: Long): ByteArray {
            if (!isIpv6) return intToBytes(lo.toInt())
            val b16 = longPairToBytes(hi, lo)
            var isMapped = true
            for (i in 0 until 10) {
                if (b16[i] != 0.toByte()) {
                    isMapped = false
                    break
                }
            }
            if (isMapped && b16[10] == 0xFF.toByte() && b16[11] == 0xFF.toByte()) {
                return byteArrayOf(b16[12], b16[13], b16[14], b16[15])
            }
            return b16
        }

        private fun intToBytes(v: Int): ByteArray = byteArrayOf(
            ((v ushr 24) and 0xFF).toByte(),
            ((v ushr 16) and 0xFF).toByte(),
            ((v ushr 8) and 0xFF).toByte(),
            (v and 0xFF).toByte()
        )

        private fun longPairToBytes(hi: Long, lo: Long): ByteArray = ByteArray(16).apply {
            for (i in 0 until 8) {
                this[i] = ((hi ushr ((7 - i) * 8)) and 0xFFL).toByte()
                this[8 + i] = ((lo ushr ((7 - i) * 8)) and 0xFFL).toByte()
            }
        }
    }
}
