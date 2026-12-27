package com.netpulse.guard.data

import android.content.Context
import android.net.Uri
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.model.ShieldCounts
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPInputStream

class BlocklistRepository(
    private val context: Context,
    private val prefs: PrefsStore
) {
    private val listsDir = File(context.filesDir, "lists").apply { mkdirs() }

    private val _shieldCounts = MutableStateFlow(ShieldCounts())
    val shieldCounts: StateFlow<ShieldCounts> = _shieldCounts.asStateFlow()

    @Synchronized
    fun loadIntoNativeEngine(): Int {
        if (!NativeEngine.ensureLoaded()) return 0
        prefs.purgeExpiredBreakGlass()
        NativeEngine.nativeResetStagingRules()

        var adsCount = 0
        var trackersCount = 0
        var oemCount = 0
        var socialCount = 0
        var malwareCount = 0
        var importedCount = 0

        runCatching {
            val adsOut = ByteArrayOutputStream(512 * 1024)
            val trkOut = ByteArrayOutputStream(64 * 1024)
            val oemOut = ByteArrayOutputStream(16 * 1024)
            val socOut = ByteArrayOutputStream(16 * 1024)
            val malOut = ByteArrayOutputStream(256 * 1024)
            var currentOut: ByteArrayOutputStream? = null

            val raw = runCatching { context.assets.open(DEFAULT_ASSET) }
                .getOrElse { context.assets.open(DEFAULT_ASSET_UNPACKED) }
            BufferedInputStream(raw, 16384).use { bis ->
                bis.mark(2)
                val b0 = bis.read()
                val b1 = bis.read()
                bis.reset()
                val textStream = if (b0 == 0x1F && b1 == 0x8B) {
                    GZIPInputStream(bis, 16384)
                } else {
                    bis
                }
                textStream.bufferedReader(Charsets.US_ASCII).useLines { lines ->
                    for (line in lines) {
                        when {
                            line.isEmpty() || line[0] == '#' -> continue
                            line == "[ads]" -> currentOut = adsOut
                            line == "[trackers]" -> currentOut = trkOut
                            line == "[oem]" -> currentOut = oemOut
                            line == "[social]" -> currentOut = socOut
                            line == "[malware]" -> currentOut = malOut
                            else -> {
                                currentOut?.let { out ->
                                    out.write(line.toByteArray(Charsets.US_ASCII))
                                    out.write('\n'.code)
                                }
                            }
                        }
                    }
                }
            }

            if (adsOut.size() > 0) adsCount = NativeEngine.nativeAddBlocklistTextBytes(adsOut.toByteArray(), NativeEngine.CAT_ADS)
            if (trkOut.size() > 0) trackersCount = NativeEngine.nativeAddBlocklistTextBytes(trkOut.toByteArray(), NativeEngine.CAT_TRACKERS)
            if (oemOut.size() > 0) oemCount = NativeEngine.nativeAddBlocklistTextBytes(oemOut.toByteArray(), NativeEngine.CAT_OEM)
            if (socOut.size() > 0) socialCount = NativeEngine.nativeAddBlocklistTextBytes(socOut.toByteArray(), NativeEngine.CAT_SOCIAL)
            if (malOut.size() > 0) malwareCount = NativeEngine.nativeAddBlocklistTextBytes(malOut.toByteArray(), NativeEngine.CAT_MALWARE)
        }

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

        for (ov in prefs.appDomainRules.value) {
            NativeEngine.nativeAddAppDomainRule(ov.uid, ov.domain, ov.isAllow)
        }

        // Merge active Break-Glass (10-min temporary allow) entries as temporary allow overrides!
        val mergedAppRules = prefs.appRules.value.toMutableMap()
        val now = System.currentTimeMillis()
        for (bg in prefs.breakGlass.value) {
            if (bg.expiresAtMs <= now) continue
            if (bg.domain.isNotEmpty()) {
                if (bg.uid >= 0) {
                    NativeEngine.nativeAddAppDomainRule(bg.uid, bg.domain, true)
                } else {
                    NativeEngine.nativeAddDomains(arrayOf(bg.domain), NativeEngine.CAT_USER_ALLOW)
                }
            } else if (bg.uid >= 0) {
                val cur = mergedAppRules[bg.uid] ?: AppRuleFlags()
                mergedAppRules[bg.uid] = cur.copy(bypassVpn = true)
            }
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
        _shieldCounts.value = ShieldCounts(
            ads = adsCount,
            trackers = trackersCount,
            oem = oemCount,
            social = socialCount,
            malware = malwareCount,
            imported = importedCount
        )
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
        private const val DEFAULT_ASSET = "default_blocklist.gz"
        private const val DEFAULT_ASSET_UNPACKED = "default_blocklist"
        private const val MAX_IMPORT_BYTES = 8L * 1024L * 1024L
    }
}
