package com.netpulse.guard

import android.app.Application
import com.netpulse.guard.data.AppInfoRepository
import com.netpulse.guard.data.BlocklistRepository
import com.netpulse.guard.data.PrefsStore
import com.netpulse.guard.data.RadarDatabase
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.service.FirewallController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class NetPulseApp : Application() {
    lateinit var prefs: PrefsStore
        private set
    lateinit var radarDb: RadarDatabase
        private set
    lateinit var appInfos: AppInfoRepository
        private set
    lateinit var blocklists: BlocklistRepository
        private set
    lateinit var controller: FirewallController
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        prefs = PrefsStore(this)
        radarDb = RadarDatabase(this)
        appInfos = AppInfoRepository(this)
        blocklists = BlocklistRepository(this, prefs, appInfos)
        controller = FirewallController(prefs, radarDb, blocklists)

        // Zero-copy mmap offline brain + one-time smart banking/UPI auto-protection scan
        appScope.launch {
            NativeEngine.ensureBrainMapped(this@NetPulseApp)
            appInfos.applySmartCriticalAutoProtection(prefs, forceScanAll = false)
            controller.preloadBlocklistCountIfNeeded()
        }
    }
}
