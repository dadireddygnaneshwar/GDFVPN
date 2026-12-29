package com.netpulse.guard.monitor

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.Build
import android.os.Process

// Optional helper using PACKAGE_USAGE_STATS strictly when granted.
// Falls back cleanly to screen-off / last-active-UID heuristics if permission is absent.
object UsageStatsHelper {
    private val OS_PUSH_SUFFIXES = arrayOf(
        "mtalk.google.com",
        "fcm.googleapis.com",
        "firebaseinstallations.googleapis.com",
        "connectivitycheck.gstatic.com",
        "time.android.com",
        "push.apple.com"
    )

    fun hasUsageAccess(context: Context): Boolean = runCatching {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        }
        mode == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    // Lightweight query called at most every 2s *only while screen is ON*.
    // Returns the active foreground package name, or null if Usage Access is not granted.
    fun queryForegroundPackage(context: Context): String? {
        if (!hasUsageAccess(context)) return null
        return runCatching {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val now = System.currentTimeMillis()
            val events = usm.queryEvents(now - 10_000L, now)
            val ev = UsageEvents.Event()
            var lastPkg: String? = null
            var lastTs = 0L
            while (events.hasNextEvent()) {
                events.getNextEvent(ev)
                val isResumed = ev.eventType == UsageEvents.Event.ACTIVITY_RESUMED
                if (isResumed && ev.timeStamp >= lastTs && ev.packageName != context.packageName) {
                    lastTs = ev.timeStamp
                    lastPkg = ev.packageName
                }
            }
            if (lastPkg != null) return@runCatching lastPkg
            val stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, now - 60_000L, now)
            stats.filter { it.packageName != context.packageName }
                .maxByOrNull { it.lastTimeUsed }?.packageName
        }.getOrNull()
    }

    fun queryLastForegroundMap(context: Context): Map<String, Long> {
        if (!hasUsageAccess(context)) return emptyMap()
        return runCatching {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val now = System.currentTimeMillis()
            val stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, now - 86_400_000L, now)
            val map = HashMap<String, Long>(stats.size)
            for (u in stats) {
                val prev = map[u.packageName] ?: 0L
                if (u.lastTimeUsed > prev) map[u.packageName] = u.lastTimeUsed
            }
            map
        }.getOrDefault(emptyMap())
    }

    fun isLikelyOsPushHost(host: String): Boolean {
        val h = host.lowercase()
        for (s in OS_PUSH_SUFFIXES) {
            if (h == s || h.endsWith(".$s")) return true
        }
        return false
    }

    fun computeGhostScore(
        attempts: Int,
        blockedCount: Int,
        topCategory: Int,
        lastFgAgoMin: Long?,
        isOsPush: Boolean,
        beaconPeriodSec: Int = 0
    ): Int {
        var score = (attempts * 3).coerceAtMost(40)
        if (blockedCount > 0) score += 12
        if (topCategory != 0) score += 18
        if (lastFgAgoMin != null && lastFgAgoMin >= 15) {
            score += 18
            if (lastFgAgoMin >= 60) score += 8
        } else if (lastFgAgoMin == null) {
            score += 6
        }
        if (beaconPeriodSec > 0) score += 32 // Metronomic stealth beacon boost!
        if (isOsPush) score -= 50
        return score.coerceIn(0, 100)
    }
}
