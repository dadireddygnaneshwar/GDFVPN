package com.netpulse.guard.data

import android.content.Context
import android.net.Uri
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.ShieldCounts
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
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
        NativeEngine.nativeResetStagingRules()

        var adsCount = 0
        var trackersCount = 0
        var oemCount = 0
        var malwareCount = 0
        var importedCount = 0

        // Parse bundled default_blocklist.gz into categorized byte streams
        runCatching {
            val adsOut = ByteArrayOutputStream(512 * 1024)
            val trkOut = ByteArrayOutputStream(64 * 1024)
            val oemOut = ByteArrayOutputStream(16 * 1024)
            val malOut = ByteArrayOutputStream(256 * 1024)
            var currentOut: ByteArrayOutputStream? = null

            val raw = runCatching { context.assets.open(DEFAULT_ASSET) }
                .getOrElse { context.assets.open(DEFAULT_ASSET_UNPACKED) }
            java.io.BufferedInputStream(raw, 16384).use { bis ->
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

            if (adsOut.size() > 0) {
                adsCount = NativeEngine.nativeAddBlocklistTextBytes(adsOut.toByteArray(), NativeEngine.CAT_ADS)
            }
            if (trkOut.size() > 0) {
                trackersCount = NativeEngine.nativeAddBlocklistTextBytes(trkOut.toByteArray(), NativeEngine.CAT_TRACKERS)
            }
            if (oemOut.size() > 0) {
                oemCount = NativeEngine.nativeAddBlocklistTextBytes(oemOut.toByteArray(), NativeEngine.CAT_OEM)
            }
            if (malOut.size() > 0) {
                malwareCount = NativeEngine.nativeAddBlocklistTextBytes(malOut.toByteArray(), NativeEngine.CAT_MALWARE)
            }
        }

        // Load user-imported local hosts / Adblock .txt files (treated as custom block)
        for (name in prefs.importedListNames.value) {
            val file = File(listsDir, name)
            if (file.isFile && file.length() in 1L..MAX_IMPORT_BYTES) {
                val bytes = file.readBytes()
                importedCount += NativeEngine.nativeAddBlocklistTextBytes(bytes, NativeEngine.CAT_USER_BLOCK)
            }
        }

        // Manual global blocklist / allowlist
        val userBlock = prefs.globalBlocklist.value
        if (userBlock.isNotEmpty()) {
            NativeEngine.nativeAddDomains(userBlock.toTypedArray(), NativeEngine.CAT_USER_BLOCK)
        }
        val userAllow = prefs.globalAllowlist.value
        if (userAllow.isNotEmpty()) {
            NativeEngine.nativeAddDomains(userAllow.toTypedArray(), NativeEngine.CAT_USER_ALLOW)
        }

        // Per-app domain overrides
        for (ov in prefs.appDomainRules.value) {
            NativeEngine.nativeAddAppDomainRule(ov.uid, ov.domain, ov.isAllow)
        }

        // Current per-app firewall flags
        val appRules = prefs.appRules.value
        if (appRules.isNotEmpty()) {
            val uids = IntArray(appRules.size)
            val flags = ByteArray(appRules.size)
            var idx = 0
            for ((uid, f) in appRules) {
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
        private const val MAX_IMPORT_BYTES = 8L * 1024L * 1024L // 8 MB safety cap
    }
}
