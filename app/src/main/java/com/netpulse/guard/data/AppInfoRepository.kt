package com.netpulse.guard.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.util.LruCache
import com.netpulse.guard.model.AppInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

class AppInfoRepository(context: Context) {
    private val pm: PackageManager = context.applicationContext.packageManager
    private val selfPkg: String = context.applicationContext.packageName

    private val uidToPair = ConcurrentHashMap<Int, Pair<String, String>>()
    @Volatile
    private var cachedApps: List<AppInfo> = emptyList()

    // Small LRU bitmap cache (~1 MB max for 64 icons at 72x72px ARGB_8888)
    private val iconCache = object : LruCache<String, Bitmap>(64) {}

    fun getInstalledApps(forceRefresh: Boolean = false): List<AppInfo> {
        if (!forceRefresh && cachedApps.isNotEmpty()) return cachedApps
        val packages = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val byUid = LinkedHashMap<Int, AppInfo>()

        for (ai in packages) {
            if (ai.packageName == selfPkg) continue
            val isSys = (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
            val label = runCatching { pm.getApplicationLabel(ai).toString() }
                .getOrDefault(ai.packageName)
            val entry = AppInfo(
                uid = ai.uid,
                packageName = ai.packageName,
                label = label,
                isSystem = isSys
            )
            // Keep first user-facing package per shared UID
            if (!byUid.containsKey(ai.uid) || (!isSys && byUid[ai.uid]?.isSystem == true)) {
                byUid[ai.uid] = entry
            }
            uidToPair[ai.uid] = Pair(entry.packageName, entry.label)
        }

        // Common Android system daemons for readable radar labels
        uidToPair.putIfAbsent(0, Pair("android.root", "Kernel / Root"))
        uidToPair.putIfAbsent(1000, Pair("android.system", "Android System"))
        uidToPair.putIfAbsent(1051, Pair("android.netd", "System DNS (netd)"))
        uidToPair.putIfAbsent(-1, Pair("unknown", "System / Unattributed"))

        val sorted = byUid.values.sortedWith(compareBy({ it.isSystem }, { it.label.lowercase() }))
        cachedApps = sorted
        return sorted
    }

    fun resolveUid(uid: Int): Pair<String, String> {
        uidToPair[uid]?.let { return it }
        val pkgs = runCatching { pm.getPackagesForUid(uid) }.getOrNull()
        val pkg = pkgs?.firstOrNull()
        val pair = if (pkg != null) {
            val label = runCatching {
                val ai = pm.getApplicationInfo(pkg, 0)
                pm.getApplicationLabel(ai).toString()
            }.getOrDefault(pkg)
            Pair(pkg, label)
        } else {
            when (uid) {
                0 -> Pair("android.root", "Kernel / Root")
                1000 -> Pair("android.system", "Android System")
                1051 -> Pair("android.netd", "System DNS (netd)")
                else -> Pair("uid:$uid", "UID $uid")
            }
        }
        uidToPair[uid] = pair
        return pair
    }

    suspend fun loadIconBitmap(packageName: String): Bitmap? {
        iconCache.get(packageName)?.let { return it }
        return withContext(Dispatchers.IO) {
            runCatching {
                val drawable = pm.getApplicationIcon(packageName)
                val size = 72
                val bmp = if (drawable is BitmapDrawable && drawable.bitmap != null) {
                    Bitmap.createScaledBitmap(drawable.bitmap, size, size, true)
                } else {
                    val b = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
                    val canvas = Canvas(b)
                    drawable.setBounds(0, 0, size, size)
                    drawable.draw(canvas)
                    b
                }
                iconCache.put(packageName, bmp)
                bmp
            }.getOrNull()
        }
    }
}
