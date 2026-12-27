package com.netpulse.guard

import android.app.Application
import com.netpulse.guard.data.AppInfoRepository
import com.netpulse.guard.data.BlocklistRepository
import com.netpulse.guard.data.PrefsStore
import com.netpulse.guard.data.RadarDatabase
import com.netpulse.guard.service.FirewallController

class NetPulseApp : Application() {
    lateinit var prefs: PrefsStore
        private set
    lateinit var radarDb: RadarDatabase
        private set
    lateinit var blocklists: BlocklistRepository
        private set
    lateinit var appInfos: AppInfoRepository
        private set
    lateinit var controller: FirewallController
        private set

    override fun onCreate() {
        super.onCreate()
        prefs = PrefsStore(this)
        radarDb = RadarDatabase(this)
        blocklists = BlocklistRepository(this, prefs)
        appInfos = AppInfoRepository(this)
        controller = FirewallController(prefs, radarDb, blocklists)
    }
}
