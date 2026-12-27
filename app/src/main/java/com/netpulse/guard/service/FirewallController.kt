package com.netpulse.guard.service

import com.netpulse.guard.data.BlocklistRepository
import com.netpulse.guard.data.PrefsStore
import com.netpulse.guard.data.RadarDatabase
import com.netpulse.guard.model.EngineStatsSnapshot
import com.netpulse.guard.model.GhostPingSummary
import com.netpulse.guard.model.NetworkSnapshot
import com.netpulse.guard.model.RadarEvent
import com.netpulse.guard.model.RadarFilter
import com.netpulse.guard.model.SparklineBucket
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class FirewallController(
    private val prefs: PrefsStore,
    private val radarDb: RadarDatabase,
    private val blocklists: BlocklistRepository
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _stats = MutableStateFlow(EngineStatsSnapshot())
    val stats: StateFlow<EngineStatsSnapshot> = _stats.asStateFlow()

    private val _network = MutableStateFlow(NetworkSnapshot())
    val network: StateFlow<NetworkSnapshot> = _network.asStateFlow()

    private val _blockedToday = MutableStateFlow(0L)
    val blockedToday: StateFlow<Long> = _blockedToday.asStateFlow()

    private val _ghostPingsToday = MutableStateFlow(0L)
    val ghostPingsToday: StateFlow<Long> = _ghostPingsToday.asStateFlow()

    private val _blockedByUid = MutableStateFlow<Map<Int, Int>>(emptyMap())
    val blockedByUid: StateFlow<Map<Int, Int>> = _blockedByUid.asStateFlow()

    private val _bgChatterByUid = MutableStateFlow<Map<Int, Int>>(emptyMap())
    val bgChatterByUid: StateFlow<Map<Int, Int>> = _bgChatterByUid.asStateFlow()

    private val _recentEvents = MutableStateFlow<List<RadarEvent>>(emptyList())
    val recentEvents: StateFlow<List<RadarEvent>> = _recentEvents.asStateFlow()

    private val _sparkline = MutableStateFlow(List(20) { SparklineBucket(0, 0) })
    val sparkline: StateFlow<List<SparklineBucket>> = _sparkline.asStateFlow()

    private val _topGhostPings = MutableStateFlow<List<GhostPingSummary>>(emptyList())
    val topGhostPings: StateFlow<List<GhostPingSummary>> = _topGhostPings.asStateFlow()

    @Volatile
    var isUiVisible: Boolean = true
        set(value) {
            field = value
            if (value) refreshFromDatabase(activeFilter)
        }

    @Volatile
    var isScreenInteractive: Boolean = true

    private var activeFilter = RadarFilter.ALL

    fun refreshFromDatabase(filter: RadarFilter = activeFilter) {
        activeFilter = filter
        scope.launch {
            val (blocked, ghosts, byUid) = radarDb.queryTodayCounts()
            _blockedToday.value = blocked
            _ghostPingsToday.value = ghosts
            _blockedByUid.value = byUid
            _bgChatterByUid.value = radarDb.queryBackgroundChatterCounts()
            _recentEvents.value = radarDb.queryRecentEvents(filter, 180)
            _sparkline.value = radarDb.querySparklineBuckets(20)
            _topGhostPings.value = radarDb.queryTopGhostPings(40)
        }
    }

    fun setRunningState(running: Boolean) {
        _stats.value = _stats.value.copy(isRunning = running)
    }

    fun onRulesReloaded(domainCount: Int) {
        _stats.value = _stats.value.copy(loadedDomains = domainCount)
    }

    fun updateNetworkSnapshot(snap: NetworkSnapshot) {
        _network.value = snap
    }

    fun updateEngineStats(arr: LongArray) {
        if (!isUiVisible || !isScreenInteractive) return
        val cur = _stats.value
        _stats.value = cur.copy(
            packetsIn = arr[0],
            packetsOut = arr[1],
            bytesAllowed = arr[2],
            bytesBlocked = arr[3],
            allowedFlows = arr[4],
            blockedFlows = arr[5],
            ghostPings = arr[6],
            dnsBlocked = arr[7],
            sniBlocked = arr[8],
            activeTcp = arr[10],
            activeUdp = arr[11]
        )
    }

    fun notifyNewEvents(newEvents: List<RadarEvent>) {
        if (newEvents.isEmpty()) return
        // Pause Live Feed chart and list redraws when screen is off or UI is backgrounded!
        if (!isUiVisible || !isScreenInteractive) return
        refreshFromDatabase(activeFilter)
    }

    fun clearRadarLogs() {
        scope.launch {
            radarDb.clearAll()
            refreshFromDatabase(activeFilter)
        }
    }

    fun preloadBlocklistCountIfNeeded() {
        if (_stats.value.loadedDomains > 0) return
        scope.launch {
            val count = blocklists.loadIntoNativeEngine()
            _stats.value = _stats.value.copy(loadedDomains = count)
        }
    }
}
