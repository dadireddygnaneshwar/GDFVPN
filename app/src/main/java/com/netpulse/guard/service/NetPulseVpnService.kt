package com.netpulse.guard.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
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
import com.netpulse.guard.model.FirewallMode
import com.netpulse.guard.model.NetworkSnapshot
import com.netpulse.guard.model.UpstreamDnsMode
import com.netpulse.guard.monitor.NetworkStateMonitor
import com.netpulse.guard.monitor.ScreenStateMonitor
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

class NetPulseVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var drainJob: Job? = null
    private var networkMonitor: NetworkStateMonitor? = null
    private var screenMonitor: ScreenStateMonitor? = null
    private lateinit var cm: ConnectivityManager
    private lateinit var app: NetPulseApp

    private val eventBuffer: ByteBuffer =
        ByteBuffer.allocateDirect(NativeEngine.EVENT_RECORD_SIZE * 256).order(ByteOrder.nativeOrder())
    private val statsArray = LongArray(12)

    @Volatile
    private var running = false

    override fun onCreate() {
        super.onCreate()
        app = application as NetPulseApp
        cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Android 14-16 FGS compliance: enter foreground immediately inside defensive try/catch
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
                    serviceScope.launch {
                        val total = app.blocklists.loadIntoNativeEngine()
                        app.controller.onRulesReloaded(total)
                        pushLiveConfig()
                    }
                }
                return START_STICKY
            }
            ACTION_UPDATE_APP_RULES -> {
                if (running) {
                    pushLiveAppRules()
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

    // Invoked via JNI from netpulse-tun worker thread before every upstream socket connect()
    fun protectSocket(fd: Int): Boolean = protect(fd)

    // Invoked via JNI on cache miss (first packet of a new 5-tuple flow)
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
        return try {
            val srcAddr = if (isIpv6 != 0) {
                InetAddress.getByAddress(longPairToBytes(srcHi, srcLo))
            } else {
                InetAddress.getByAddress(intToBytes(srcLo.toInt()))
            }
            val dstAddr = if (isIpv6 != 0) {
                InetAddress.getByAddress(longPairToBytes(dstHi, dstLo))
            } else {
                InetAddress.getByAddress(intToBytes(dstLo.toInt()))
            }
            cm.getConnectionOwnerUid(
                proto,
                InetSocketAddress(srcAddr, srcPort),
                InetSocketAddress(dstAddr, dstPort)
            )
        } catch (_: Throwable) {
            -1
        }
    }

    private fun startTunnel() {
        if (running) return
        if (!NativeEngine.ensureLoaded()) {
            Log.e(TAG, "Native library failed to load")
            stopTunnel()
            stopSelf()
            return
        }

        val settings = app.prefs.settings.value
        val builder = Builder()
            .setSession("NetPulse Guard")
            .setMtu(1500)
            .addAddress(TUN_IPV4, 32)
            .addDnsServer(VIRTUAL_DNS_IPV4)

        if (settings.engineMode == FirewallMode.FULL_FIREWALL) {
            builder.addRoute("0.0.0.0", 0)
            // Route IPv6 into TUN so IPv6 tracker leaks are intercepted/guarded cleanly
            runCatching {
                builder.addAddress(TUN_IPV6, 128)
                builder.addRoute("::", 0)
            }.onFailure {
                Log.w(TAG, "IPv6 TUN route unavailable on this ROM: ${it.message}")
            }
        } else {
            // Eco DNS-Only mode: only virtual DNS IP routes through TUN
            builder.addRoute(VIRTUAL_DNS_IPV4, 32)
        }

        // Critical self-loop protection
        runCatching { builder.addDisallowedApplication(packageName) }

        // User-exempted apps (e.g., banking/UPI apps) bypass VPN entirely
        val allAppsByUid = app.appInfos.getInstalledApps().groupBy { it.uid }
        for ((uid, flags) in app.prefs.appRules.value) {
            if (flags.bypassVpn) {
                allAppsByUid[uid]?.forEach { info ->
                    if (info.packageName != packageName) {
                        runCatching { builder.addDisallowedApplication(info.packageName) }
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

        // Start monitors first so native engine receives initial network & screen state
        networkMonitor = NetworkStateMonitor(this) { snap ->
            app.controller.updateNetworkSnapshot(snap)
            pushNetworkState(snap)
        }.also { it.start() }

        screenMonitor = ScreenStateMonitor(
            context = this,
            sleepShieldEnabledProvider = { app.prefs.settings.value.sleepShieldEnabled },
            graceSecondsProvider = { app.prefs.settings.value.sleepShieldGraceSec },
            onStateChanged = { screenOff, sleepActive ->
                if (running) {
                    NativeEngine.nativeSetScreenState(screenOff, sleepActive)
                }
            }
        ).also { it.start() }

        serviceScope.launch {
            val loaded = app.blocklists.loadIntoNativeEngine()
            app.controller.onRulesReloaded(loaded)
            pushLiveConfig()
            networkMonitor?.snapshot?.value?.let { pushNetworkState(it) }
            screenMonitor?.let { NativeEngine.nativeSetScreenState(it.isScreenOff.value, it.sleepShieldActive.value) }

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

        if (NativeEngine.ensureLoaded()) {
            NativeEngine.nativeStop()
        }
        runCatching { tunInterface?.close() }
        tunInterface = null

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
            while (isActive && running) {
                delay(1500L)
                val count = NativeEngine.nativeDrainEventsInto(eventBuffer)
                if (count > 0) {
                    val events = NativeEngine.decodeEventBuffer(eventBuffer, count) { uid ->
                        app.appInfos.resolveUid(uid)
                    }
                    app.radarDb.insertBatchAndPrune(events, app.prefs.settings.value.retentionHours)
                    app.controller.notifyNewEvents(events)
                }

                NativeEngine.nativeGetStats(statsArray)
                app.controller.updateEngineStats(statsArray)

                // Update persistent notification every ~6 seconds to stay battery-friendly
                if (++tick % 4 == 0) {
                    val blocked = statsArray[5]
                    val nm = getSystemService(NotificationManager::class.java)
                    nm.notify(NOTIF_ID, buildNotification(app.prefs.settings.value.engineMode, blocked))
                }
            }
        }
    }

    private fun pushLiveConfig() {
        val s = app.prefs.settings.value
        NativeEngine.nativeSetConfig(s.blockQuic, s.blockIpv6Leaks, s.dnsBlockMode.code, s.shieldMask)
        screenMonitor?.refreshPolicy()
    }

    private fun pushLiveAppRules() {
        val rules = app.prefs.appRules.value
        val uids = IntArray(rules.size)
        val flags = ByteArray(rules.size)
        var i = 0
        for ((uid, f) in rules) {
            uids[i] = uid
            flags[i] = f.toBitmask()
            i++
        }
        NativeEngine.nativeUpdateAppRulesLive(uids, flags)
    }

    private fun pushNetworkState(snap: NetworkSnapshot) {
        val s = app.prefs.settings.value
        val upstream = when (s.upstreamDnsMode) {
            UpstreamDnsMode.SYSTEM -> snap.systemDnsServers.firstOrNull { HostsParser.parseIpv4OrIpv6(it) != null } ?: "1.1.1.1"
            UpstreamDnsMode.CLOUDFLARE -> "1.1.1.1"
            UpstreamDnsMode.QUAD9 -> "9.9.9.9"
            UpstreamDnsMode.CUSTOM -> HostsParser.parseIpv4OrIpv6(s.customUpstreamDns) ?: "9.9.9.9"
        }
        NativeEngine.nativeSetNetworkState(snap.kind.code, upstream)
    }

    private fun refreshQuickSettingsTile() {
        runCatching {
            TileService.requestListeningState(
                this,
                ComponentName(this, NetPulseTileService::class.java)
            )
        }
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.notif_channel_desc)
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(mode: FirewallMode, blockedSession: Long): Notification {
        val openPi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = Intent(this, NetPulseVpnService::class.java).apply { action = ACTION_STOP }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_tile)
            .setContentTitle("NetPulse Guard · ${mode.label}")
            .setContentText("Local firewall active · $blockedSession blocked this session")
            .setContentIntent(openPi)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Stop", stopPi).build())
            .build()
    }

    companion object {
        private const val TAG = "NetPulseVpnService"
        private const val CHANNEL_ID = "netpulse_firewall"
        private const val NOTIF_ID = 1001
        private const val TUN_IPV4 = "10.111.222.1"
        private const val VIRTUAL_DNS_IPV4 = "10.111.222.2"
        private const val TUN_IPV6 = "fd00:111:222::1"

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
