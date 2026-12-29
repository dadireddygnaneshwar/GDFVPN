package com.netpulse.guard.data

import android.content.Context
import android.net.Uri
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.model.ShieldCounts
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File

class BlocklistRepository(
    private val context: Context,
    private val prefs: PrefsStore,
    private val appInfos: AppInfoRepository
) {
    private val listsDir = File(context.filesDir, "lists").apply { mkdirs() }

    private val _shieldCounts = MutableStateFlow(ShieldCounts())
    val shieldCounts: StateFlow<ShieldCounts> = _shieldCounts.asStateFlow()

    @Synchronized
    fun loadIntoNativeEngine(): Int {
        if (!NativeEngine.ensureLoaded()) return 0
        // Zero-copy POSIX mmap of rules_tiered.bin, entity_graph.bin, asn_ip.bin
        val mapped = NativeEngine.ensureBrainMapped(context)
        prefs.purgeExpiredBreakGlass()
        NativeEngine.nativeResetStagingRules()

        var importedCount = 0
        for (name in prefs.importedListNames.value) {
            val file = File(listsDir, name)
            if (file.isFile && file.length() in 1L..MAX_IMPORT_BYTES) {
                importedCount += NativeEngine.nativeAddBlocklistTextBytes(file.readBytes(), NativeEngine.CAT_USER_BLOCK)
            }
        }

        val userBlock = prefs.globalBlocklist.value
        if (userBlock.isNotEmpty()) {
            NativeEngine.nativeAddDomains(userBlock.toTypedArray(), NativeEngine.CAT_USER_BLOCK)
        }
        val userAllow = prefs.globalAllowlist.value
        if (userAllow.isNotEmpty()) {
            NativeEngine.nativeAddDomains(userAllow.toTypedArray(), NativeEngine.CAT_USER_ALLOW)
        }

        // Per-app manual overrides & permanent scoped self-healed rules
        for (ov in prefs.appDomainRules.value) {
            NativeEngine.nativeAddAppDomainRule(ov.uid, ov.domain, ov.isAllow, ov.isSelfHealed)
        }

        // Merge active Break-Glass (10m test fix / 15m app exemption) entries
        val mergedAppRules = prefs.appRules.value.toMutableMap()
        val now = System.currentTimeMillis()
        for (bg in prefs.breakGlass.value) {
            if (bg.expiresAtMs <= now) continue
            if (bg.domain.isNotEmpty()) {
                if (bg.uid >= 0) {
                    NativeEngine.nativeAddAppDomainRule(bg.uid, bg.domain, true, true)
                } else {
                    NativeEngine.nativeAddDomains(arrayOf(bg.domain), NativeEngine.CAT_USER_ALLOW)
                }
            } else if (bg.uid >= 0) {
                val cur = mergedAppRules[bg.uid] ?: AppRuleFlags()
                mergedAppRules[bg.uid] = cur.copy(bypassVpn = true)
            }
        }

        // Push app metadata (entityId, cloud/media/critical flags, pkgName) for first-party & heuristic matching
        val installed = appInfos.getInstalledApps()
        for (info in installed) {
            var pFlags = 0
            if (info.isCriticalAutoProtected) pFlags = pFlags or NativeEngine.PKG_FLAG_CRITICAL
            if (info.isCloudBackup) pFlags = pFlags or NativeEngine.PKG_FLAG_CLOUD_BACKUP
            if (info.isMediaOrComms) pFlags = pFlags or NativeEngine.PKG_FLAG_MEDIA_COMMS
            NativeEngine.nativeAddStagingAppMeta(info.uid, info.entityId, pFlags, info.packageName)
        }

        if (mergedAppRules.isNotEmpty()) {
            val uids = IntArray(mergedAppRules.size)
            val flags = ByteArray(mergedAppRules.size)
            var idx = 0
            for ((uid, f) in mergedAppRules) {
                uids[idx] = uid
                flags[idx] = f.toBitmask()
                idx++
            }
            NativeEngine.nativeSetStagingAppRules(uids, flags)
        }

        val total = NativeEngine.nativeCommitRules()
        val bc = if (mapped) runCatching { NativeEngine.nativeGetBrainCounts() }.getOrNull() else null
        if (bc != null && bc.size >= 6) {
            _shieldCounts.value = ShieldCounts(
                imported = importedCount,
                tier0 = bc[0],
                tier1 = bc[1],
                tier2 = bc[2],
                tier3 = bc[3],
                cdnSkip = bc[4],
                asnRanges = bc[5]
            )
        } else {
            _shieldCounts.value = ShieldCounts(imported = importedCount)
        }
        return total
    }

    fun importLocalList(uri: Uri, displayName: String): Int {
        val safeName = displayName.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifEmpty {
            "custom_${System.currentTimeMillis()}.txt"
        }
        val outFile = File(listsDir, safeName)
        var validCount = 0
        context.contentResolver.openInputStream(uri)?.use { input ->
            val sb = StringBuilder(4096)
            var totalBytes = 0L
            input.bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (line in lines) {
                    val domain = HostsParser.parseLine(line) ?: continue
                    sb.append(domain).append('\n')
                    totalBytes += domain.length + 1
                    validCount++
                    if (totalBytes >= MAX_IMPORT_BYTES) break
                }
            }
            if (validCount > 0) {
                outFile.writeText(sb.toString(), Charsets.UTF_8)
                prefs.addImportedListName(safeName)
            }
        }
        return validCount
    }

    fun deleteImportedList(name: String) {
        val file = File(listsDir, name)
        if (file.exists()) file.delete()
        prefs.removeImportedListName(name)
    }

    companion object {
        private const val MAX_IMPORT_BYTES = 8L * 1024L * 1024L
    }
}
