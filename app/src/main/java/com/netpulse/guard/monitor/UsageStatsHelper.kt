package com.netpulse.guard.monitor

import android.app.AppOpsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.Build
import android.os.Process

// Optional helper using PACKAGE_USAGE_STATS strictly when granted.
// Falls back cleanly to screen-off heuristics if permission is absent.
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
        isOsPush: Boolean
    ): Int {
        var score = (attempts * 3).coerceAtMost(45)
        if (blockedCount > 0) score += 15
        if (topCategory != 0) score += 20
        if (lastFgAgoMin != null && lastFgAgoMin >= 15) {
            score += 20
            if (lastFgAgoMin >= 60) score += 10
        } else if (lastFgAgoMin == null) {
            // Fallback when usage access isn't granted: moderate baseline
            score += 8
        }
        if (isOsPush) score -= 45
        return score.coerceIn(0, 100)
    }
}
