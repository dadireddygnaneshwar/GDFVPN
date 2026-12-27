package com.netpulse.guard.data

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppDomainStats
import com.netpulse.guard.model.AppTrafficBreakdown
import com.netpulse.guard.model.GhostPingSummary
import com.netpulse.guard.model.ObserveDomainItem
import com.netpulse.guard.model.ObserveReport
import com.netpulse.guard.model.RadarEvent
import com.netpulse.guard.model.RadarFilter
import com.netpulse.guard.model.SparklineBucket
import com.netpulse.guard.monitor.UsageStatsHelper

class RadarDatabase(context: Context) :
    SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION) {

    private val appContext = context.applicationContext

    init {
        setWriteAheadLoggingEnabled(true)
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS radar_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_ms INTEGER NOT NULL,
                uid INTEGER NOT NULL,
                pkg_name TEXT NOT NULL,
                app_name TEXT NOT NULL,
                domain TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol INTEGER NOT NULL,
                action INTEGER NOT NULL,
                category INTEGER NOT NULL,
                flags INTEGER NOT NULL,
                bytes INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_events_ts ON radar_events(ts_ms DESC)")
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_events_uid ON radar_events(uid, ts_ms DESC)")
        db.execSQL("CREATE INDEX IF NOT EXISTS idx_events_action ON radar_events(action, ts_ms DESC)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        db.execSQL("DROP TABLE IF EXISTS radar_events")
        onCreate(db)
    }

    fun insertBatchAndPrune(events: List<RadarEvent>, retentionHours: Int) {
        if (events.isEmpty()) return
        val db = writableDatabase
        db.beginTransaction()
        try {
            val stmt = db.compileStatement(
                """
                INSERT INTO radar_events
                (ts_ms, uid, pkg_name, app_name, domain, dst_ip, src_port, dst_port, protocol, action, category, flags, bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """.trimIndent()
            )
            for (e in events) {
                stmt.clearBindings()
                stmt.bindLong(1, e.timestampMs)
                stmt.bindLong(2, e.uid.toLong())
                stmt.bindString(3, e.packageName)
                stmt.bindString(4, e.appName)
                stmt.bindString(5, e.domain)
                stmt.bindString(6, e.dstIp)
                stmt.bindLong(7, e.srcPort.toLong())
                stmt.bindLong(8, e.dstPort.toLong())
                stmt.bindLong(9, e.protocol.toLong())
                stmt.bindLong(10, e.action.toLong())
                stmt.bindLong(11, e.category.toLong())
                stmt.bindLong(12, e.flags.toLong())
                stmt.bindLong(13, e.bytes)
                stmt.executeInsert()
            }
            stmt.close()

            val cutoff = System.currentTimeMillis() - retentionHours.coerceAtLeast(1) * 3_600_000L
            db.delete("radar_events", "ts_ms < ?", arrayOf(cutoff.toString()))

            db.execSQL(
                """
                DELETE FROM radar_events WHERE id <= (
                    SELECT id FROM radar_events ORDER BY id DESC LIMIT 1 OFFSET $MAX_ROWS
                )
                """.trimIndent()
            )
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun clearAll() {
        writableDatabase.delete("radar_events", null, null)
    }

    fun queryRecentEvents(filter: RadarFilter, limit: Int = 200): List<RadarEvent> {
        val trackerMask = NativeEngine.CAT_TRACKERS or NativeEngine.CAT_OEM or NativeEngine.CAT_SOCIAL
        val where = when (filter) {
            RadarFilter.ALL -> null
            RadarFilter.BLOCKED -> "action != 0"
            RadarFilter.SCREEN_OFF -> "(flags & 1) != 0"
            RadarFilter.TRACKERS -> "(category & $trackerMask) != 0"
        }
        val out = ArrayList<RadarEvent>(limit.coerceAtMost(200))
        readableDatabase.query(
            "radar_events",
            null,
            where,
            null,
            null,
            null,
            "id DESC",
            limit.toString()
        ).use { c ->
            while (c.moveToNext()) {
                out.add(
                    RadarEvent(
                        id = c.getLong(0),
                        timestampMs = c.getLong(1),
                        uid = c.getInt(2),
                        packageName = c.getString(3),
                        appName = c.getString(4),
                        domain = c.getString(5),
                        dstIp = c.getString(6),
                        srcPort = c.getInt(7),
                        dstPort = c.getInt(8),
                        protocol = c.getInt(9),
                        action = c.getInt(10),
                        category = c.getInt(11),
                        flags = c.getInt(12),
                        bytes = c.getLong(13)
                    )
                )
            }
        }
        return out
    }

    fun queryTodayCounts(): Triple<Long, Long, Map<Int, Int>> {
        val dayStart = System.currentTimeMillis() - 86_400_000L
        var blockedToday = 0L
        var ghostPingsToday = 0L
        val blockedByUid = HashMap<Int, Int>()

        readableDatabase.rawQuery(
            "SELECT uid, COUNT(*) FROM radar_events WHERE ts_ms >= ? AND action != 0 GROUP BY uid",
            arrayOf(dayStart.toString())
        ).use { c ->
            while (c.moveToNext()) {
                val uid = c.getInt(0)
                val cnt = c.getInt(1)
                blockedByUid[uid] = cnt
                blockedToday += cnt
            }
        }
        readableDatabase.rawQuery(
            "SELECT COUNT(*) FROM radar_events WHERE ts_ms >= ? AND (flags & 1) != 0",
            arrayOf(dayStart.toString())
        ).use { c ->
            if (c.moveToFirst()) ghostPingsToday = c.getLong(0)
        }
        return Triple(blockedToday, ghostPingsToday, blockedByUid)
    }

    fun queryBackgroundChatterCounts(): Map<Int, Int> {
        val out = HashMap<Int, Int>()
        val since = System.currentTimeMillis() - 86_400_000L
        readableDatabase.rawQuery(
            "SELECT uid, COUNT(*) FROM radar_events WHERE ts_ms >= ? AND (flags & 1) != 0 GROUP BY uid",
            arrayOf(since.toString())
        ).use { c ->
            while (c.moveToNext()) {
                out[c.getInt(0)] = c.getInt(1)
            }
        }
        return out
    }

    fun queryTopGhostPings(limit: Int = 50): List<GhostPingSummary> {
        val out = mutableListOf<GhostPingSummary>()
        val now = System.currentTimeMillis()
        val since = now - 86_400_000L
        val lastFgMap = UsageStatsHelper.queryLastForegroundMap(appContext)

        readableDatabase.rawQuery(
            """
            SELECT uid, pkg_name, app_name,
                   CASE WHEN domain != '' THEN domain ELSE dst_ip END AS host,
                   COUNT(*) AS attempts,
                   SUM(CASE WHEN action != 0 THEN 1 ELSE 0 END) AS blocked_cnt,
                   SUM(bytes) AS total_bytes,
                   MAX(ts_ms) AS last_ts,
                   MAX(category) AS top_cat
            FROM radar_events
            WHERE ts_ms >= ? AND (flags & 1) != 0
            GROUP BY uid, host
            ORDER BY attempts DESC, total_bytes DESC
            LIMIT ?
            """.trimIndent(),
            arrayOf(since.toString(), (limit * 2).toString())
        ).use { c ->
            while (c.moveToNext()) {
                val pkg = c.getString(1)
                val host = c.getString(3)
                val attempts = c.getInt(4)
                val blocked = c.getInt(5)
                val topCat = c.getInt(8)
                val lastFgMs = lastFgMap[pkg]
                val fgAgoMin = if (lastFgMs != null && lastFgMs > 0L) {
                    ((now - lastFgMs) / 60_000L).coerceAtLeast(0L)
                } else null
                val isOsPush = UsageStatsHelper.isLikelyOsPushHost(host)
                val score = UsageStatsHelper.computeGhostScore(attempts, blocked, topCat, fgAgoMin, isOsPush)
                out.add(
                    GhostPingSummary(
                        uid = c.getInt(0),
                        packageName = pkg,
                        appName = c.getString(2),
                        domain = host,
                        attempts = attempts,
                        blockedCount = blocked,
                        totalBytes = c.getLong(6),
                        lastSeenMs = c.getLong(7),
                        ghostScore = score,
                        isLikelyOsPush = isOsPush,
                        lastFgAgoMin = fgAgoMin,
                        topCategory = topCat
                    )
                )
            }
        }
        return out.sortedWith(compareByDescending<GhostPingSummary> { it.ghostScore }.thenByDescending { it.attempts })
            .take(limit)
    }

    fun queryObserveReport(uid: Int, sinceMs: Long): ObserveReport {
        val core = mutableListOf<ObserveDomainItem>()
        val trackers = mutableListOf<ObserveDomainItem>()
        readableDatabase.rawQuery(
            """
            SELECT domain, MAX(category) AS cat, COUNT(*) AS cnt
            FROM radar_events
            WHERE uid = ? AND ts_ms >= ? AND domain != ''
            GROUP BY domain
            ORDER BY cnt DESC
            LIMIT 80
            """.trimIndent(),
            arrayOf(uid.toString(), sinceMs.toString())
        ).use { c ->
            while (c.moveToNext()) {
                val dom = c.getString(0)
                val cat = c.getInt(1)
                val cnt = c.getInt(2)
                if ((cat and NativeEngine.SHIELD_ALL_MASK) != 0) {
                    trackers.add(ObserveDomainItem(dom, cat, cnt))
                } else {
                    core.add(ObserveDomainItem(dom, 0, cnt))
                }
            }
        }
        return ObserveReport(uid, core, trackers)
    }

    fun queryAppBreakdown(uid: Int): AppTrafficBreakdown {
        var total = 0
        var blocked = 0
        var ghosts = 0
        var wifiBytes = 0L
        var mobileBytes = 0L

        readableDatabase.rawQuery(
            """
            SELECT COUNT(*),
                   SUM(CASE WHEN action != 0 THEN 1 ELSE 0 END),
                   SUM(CASE WHEN (flags & 1) != 0 THEN 1 ELSE 0 END),
                   SUM(CASE WHEN (flags & 2) = 0 THEN bytes ELSE 0 END),
                   SUM(CASE WHEN (flags & 2) != 0 THEN bytes ELSE 0 END)
            FROM radar_events WHERE uid = ?
            """.trimIndent(),
            arrayOf(uid.toString())
        ).use { c ->
            if (c.moveToFirst()) {
                total = c.getInt(0)
                blocked = c.getInt(1)
                ghosts = c.getInt(2)
                wifiBytes = c.getLong(3)
                mobileBytes = c.getLong(4)
            }
        }

        val domains = mutableListOf<AppDomainStats>()
        readableDatabase.rawQuery(
            """
            SELECT CASE WHEN domain != '' THEN domain ELSE dst_ip END AS host,
                   COUNT(*) AS attempts,
                   SUM(CASE WHEN action != 0 THEN 1 ELSE 0 END) AS blocked_cnt,
                   SUM(bytes) AS total_bytes,
                   MAX(ts_ms) AS last_ts
            FROM radar_events
            WHERE uid = ?
            GROUP BY host
            ORDER BY attempts DESC, last_ts DESC
            LIMIT 60
            """.trimIndent(),
            arrayOf(uid.toString())
        ).use { c ->
            while (c.moveToNext()) {
                domains.add(
                    AppDomainStats(
                        domain = c.getString(0),
                        attempts = c.getInt(1),
                        blockedCount = c.getInt(2),
                        bytes = c.getLong(3),
                        lastSeenMs = c.getLong(4)
                    )
                )
            }
        }

        return AppTrafficBreakdown(uid, total, blocked, ghosts, wifiBytes, mobileBytes, domains)
    }

    fun querySparklineBuckets(bucketCount: Int = 20): List<SparklineBucket> {
        val now = System.currentTimeMillis()
        val windowMs = 60_000L
        val startMs = now - bucketCount * windowMs
        val allowedArr = IntArray(bucketCount)
        val blockedArr = IntArray(bucketCount)

        readableDatabase.rawQuery(
            "SELECT ts_ms, action FROM radar_events WHERE ts_ms >= ?",
            arrayOf(startMs.toString())
        ).use { c ->
            while (c.moveToNext()) {
                val ts = c.getLong(0)
                val action = c.getInt(1)
                val idx = ((ts - startMs) / windowMs).toInt().coerceIn(0, bucketCount - 1)
                if (action == 0) allowedArr[idx]++ else blockedArr[idx]++
            }
        }
        return List(bucketCount) { i -> SparklineBucket(allowedArr[i], blockedArr[i]) }
    }

    fun exportCsv(): String {
        val events = queryRecentEvents(RadarFilter.ALL, limit = 5000)
        val sb = StringBuilder(events.size * 96 + 128)
        sb.append("timestamp_ms,uid,package,app_name,domain,dst_ip,dst_port,protocol,action,category,screen_off,cellular,cname_block,observe,bytes\n")
        for (e in events) {
            sb.append(e.timestampMs).append(',')
                .append(e.uid).append(',')
                .append(csvEsc(e.packageName)).append(',')
                .append(csvEsc(e.appName)).append(',')
                .append(csvEsc(e.domain)).append(',')
                .append(e.dstIp).append(',')
                .append(e.dstPort).append(',')
                .append(e.protocolLabel).append(',')
                .append(NativeEngine.actionLabel(e.action)).append(',')
                .append(NativeEngine.categoryLabel(e.category)).append(',')
                .append(e.isScreenOff).append(',')
                .append(e.isCellular).append(',')
                .append(e.isCnameBlock).append(',')
                .append(e.isObserve).append(',')
                .append(e.bytes).append('\n')
        }
        return sb.toString()
    }

    companion object {
        private const val DB_NAME = "netpulse_radar.db"
        private const val DB_VERSION = 1
        private const val MAX_ROWS = 50_000

        private fun csvEsc(s: String): String =
            if (s.contains(',') || s.contains('"') || s.contains('\n')) {
                "\"${s.replace("\"", "\"\"")}\""
            } else s
    }
}
