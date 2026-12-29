package com.netpulse.guard.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.os.Build
import android.util.LruCache
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppInfo
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.model.AppSmartProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

class AppInfoRepository(context: Context) {
    private val appCtx = context.applicationContext
    private val pm: PackageManager = appCtx.packageManager
    private val selfPkg: String = appCtx.packageName

    private val uidToPair = ConcurrentHashMap<Int, Pair<String, String>>()
    @Volatile
    private var cachedApps: List<AppInfo> = emptyList()

    // Small LRU bitmap cache (~1 MB max for 64 icons at 72x72px ARGB_8888)
    private val iconCache = object : LruCache<String, Bitmap>(64) {}

    fun getInstalledApps(forceRefresh: Boolean = false): List<AppInfo> {
        if (!forceRefresh && cachedApps.isNotEmpty()) return cachedApps
        NativeEngine.ensureBrainMapped(appCtx)

        val packages = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val byUid = LinkedHashMap<Int, AppInfo>()

        for (ai in packages) {
            if (ai.packageName == selfPkg) continue
            val isSys = (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
            val label = runCatching { pm.getApplicationLabel(ai).toString() }
                .getOrDefault(ai.packageName)

            val packed = runCatching { NativeEngine.nativeGetEntityInfoForPkg(ai.packageName) }.getOrDefault(0)
            val entityId = packed and 0x0FFF
            val pkgFlags = (packed ushr 12) and 0x0F
            val entityName = if (entityId > 0) NativeEngine.entityNameSafe(entityId) else ""

            val isHeuristicCritical = isCriticalPackageHeuristic(ai.packageName, label)
            val isCritical = ((pkgFlags and NativeEngine.PKG_FLAG_CRITICAL) != 0) || isHeuristicCritical
            val isCloud = (pkgFlags and NativeEngine.PKG_FLAG_CLOUD_BACKUP) != 0
            val isMediaCategory = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                (ai.category == ApplicationInfo.CATEGORY_AUDIO || ai.category == ApplicationInfo.CATEGORY_VIDEO)
            val isMedia = ((pkgFlags and NativeEngine.PKG_FLAG_MEDIA_COMMS) != 0) || isMediaCategory

            val entry = AppInfo(
                uid = ai.uid,
                packageName = ai.packageName,
                label = label,
                isSystem = isSys,
                entityId = entityId,
                entityName = entityName,
                isCriticalAutoProtected = isCritical && !isSys,
                isCloudBackup = isCloud,
                isMediaOrComms = isMedia
            )
            // Keep first user-facing package per shared UID
            val existing = byUid[ai.uid]
            if (existing == null || (!isSys && existing.isSystem) || (entry.isCriticalAutoProtected && !existing.isCriticalAutoProtected)) {
                byUid[ai.uid] = entry
            }
            uidToPair[ai.uid] = Pair(entry.packageName, entry.label)
        }

        // Common Android system daemons for readable radar labels
        uidToPair.putIfAbsent(0, Pair("android.root", "Kernel / Root"))
        uidToPair.putIfAbsent(1000, Pair("android.system", "Android System"))
        uidToPair.putIfAbsent(1001, Pair("android.radio", "Radio / IMS / VoWiFi"))
        uidToPair.putIfAbsent(1051, Pair("android.netd", "System DNS (netd)"))
        uidToPair.putIfAbsent(1073, Pair("android.networkstack", "Network Stack"))
        uidToPair.putIfAbsent(-1, Pair("unknown", "System / Unattributed"))

        val sorted = byUid.values.sortedWith(compareBy({ it.isSystem }, { it.label.lowercase() }))
        cachedApps = sorted
        return sorted
    }

    /**
     * Auto-assigns Transparent (Banking/UPI/Auth/Gov/Emergency) profile to newly detected
     * critical apps when the user hasn't explicitly configured a rule for that UID yet.
     */
    fun applySmartCriticalAutoProtection(prefs: PrefsStore, forceScanAll: Boolean = false): Int {
        val apps = getInstalledApps(forceRefresh = forceScanAll)
        if (!forceScanAll && prefs.autoProtectInitialized) return 0
        var protectedCount = 0
        for (info in apps) {
            if (info.isCriticalAutoProtected && !prefs.hasExplicitAppRule(info.uid)) {
                prefs.setAppRule(info.uid, AppRuleFlags().withProfile(AppSmartProfile.TRANSPARENT))
                protectedCount++
            }
        }
        prefs.autoProtectInitialized = true
        return protectedCount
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
                1001 -> Pair("android.radio", "Radio / IMS / VoWiFi")
                1051 -> Pair("android.netd", "System DNS (netd)")
                1073 -> Pair("android.networkstack", "Network Stack")
                else -> Pair("uid:$uid", "UID $uid")
            }
        }
        uidToPair[uid] = pair
        return pair
    }

    fun findAppByUid(uid: Int): AppInfo? = getInstalledApps().firstOrNull { it.uid == uid }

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

    companion object {
        private val CRITICAL_REGEX = Regex(
            "(bank|banking|upi|bhim|payzapp|imobile|yono|netbanking|wallet|paytm|phonepe|razorpay|payu|cred|" +
                "authenticator|totp|passkey|keepass|bitwarden|1password|yubioath|duosecurity|authy|twofas|aegis|freeotp|" +
                "digilocker|aadhaar|umang|parivahan|incometax|epfo|irctc|emergency|dialer|telecom|paisa|zerodha|groww|upstox|broker)",
            RegexOption.IGNORE_CASE
        )

        fun isCriticalPackageHeuristic(pkgName: String, label: String): Boolean {
            if (pkgName.startsWith("com.android.emergency") || pkgName.startsWith("com.android.phone")) return true
            if (CRITICAL_REGEX.containsMatchIn(pkgName)) return true
            // Avoid matching generic "pay" words in games; require strong labels
            return label.contains("Bank", ignoreCase = true) ||
                label.contains("Authenticator", ignoreCase = true) ||
                label.contains("UPI", ignoreCase = true) ||
                label.contains("DigiLocker", ignoreCase = true)
        }
    }
}
