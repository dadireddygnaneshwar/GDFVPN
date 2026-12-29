package com.netpulse.guard.data

import android.content.Context
import android.content.SharedPreferences
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppDomainRule
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.model.BreakGlassEntry
import com.netpulse.guard.model.DnsBlockMode
import com.netpulse.guard.model.FalsePositiveSuggestion
import com.netpulse.guard.model.FirewallMode
import com.netpulse.guard.model.FirewallSettings
import com.netpulse.guard.model.ScopedRepairEntry
import com.netpulse.guard.model.UpstreamDnsMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class PrefsStore(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(readSettings())
    val settings: StateFlow<FirewallSettings> = _settings.asStateFlow()

    private val _appRules = MutableStateFlow(readAllAppRules())
    val appRules: StateFlow<Map<Int, AppRuleFlags>> = _appRules.asStateFlow()

    private val _globalAllowlist = MutableStateFlow(readStringSet(KEY_ALLOWLIST))
    val globalAllowlist: StateFlow<Set<String>> = _globalAllowlist.asStateFlow()

    private val _globalBlocklist = MutableStateFlow(readStringSet(KEY_BLOCKLIST))
    val globalBlocklist: StateFlow<Set<String>> = _globalBlocklist.asStateFlow()

    private val _appDomainRules = MutableStateFlow(readAppDomainRules())
    val appDomainRules: StateFlow<List<AppDomainRule>> = _appDomainRules.asStateFlow()

    private val _scopedRepairs = MutableStateFlow(readScopedRepairs())
    val scopedRepairs: StateFlow<List<ScopedRepairEntry>> = _scopedRepairs.asStateFlow()

    private val _falsePositiveSuggestions = MutableStateFlow<List<FalsePositiveSuggestion>>(emptyList())
    val falsePositiveSuggestions: StateFlow<List<FalsePositiveSuggestion>> = _falsePositiveSuggestions.asStateFlow()

    private val _importedListNames = MutableStateFlow(readStringSet(KEY_IMPORTED_LISTS))
    val importedListNames: StateFlow<Set<String>> = _importedListNames.asStateFlow()

    private val _breakGlass = MutableStateFlow(readBreakGlass())
    val breakGlass: StateFlow<List<BreakGlassEntry>> = _breakGlass.asStateFlow()

    private val _observeStartTimes = MutableStateFlow(readObserveStarts())
    val observeStartTimes: StateFlow<Map<Int, Long>> = _observeStartTimes.asStateFlow()

    init {
        recomputeFalsePositiveSuggestions()
    }

    var wasFirewallEnabled: Boolean
        get() = prefs.getBoolean(KEY_ENABLED, false)
        set(value) = prefs.edit().putBoolean(KEY_ENABLED, value).apply()

    var autoProtectInitialized: Boolean
        get() = prefs.getBoolean(KEY_AUTO_PROTECT_INIT, false)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_PROTECT_INIT, value).apply()

    private fun readSettings(): FirewallSettings {
        val dnsModeName = prefs.getString(KEY_UPSTREAM_MODE, UpstreamDnsMode.SYSTEM.name)
        val dnsMode = runCatching { UpstreamDnsMode.valueOf(dnsModeName ?: "") }
            .getOrDefault(UpstreamDnsMode.SYSTEM)
        return FirewallSettings(
            engineMode = FirewallMode.fromCode(prefs.getInt(KEY_ENGINE_MODE, 0)),
            blockQuic = prefs.getBoolean(KEY_BLOCK_QUIC, false),
            suppressIpv6Aaaa = prefs.getBoolean(KEY_SUPPRESS_AAAA, false),
            strictDnsGuard = prefs.getBoolean(KEY_STRICT_DNS, false),
            dnsBlockMode = DnsBlockMode.fromCode(prefs.getInt(KEY_DNS_BLOCK_MODE, 0)),
            shieldMask = prefs.getInt(KEY_SHIELD_MASK, NativeEngine.SHIELD_ALL_MASK),
            upstreamDnsMode = dnsMode,
            customUpstreamDns = prefs.getString(KEY_CUSTOM_DNS, "9.9.9.9") ?: "9.9.9.9",
            sleepShieldEnabled = prefs.getBoolean(KEY_SLEEP_ENABLED, false),
            sleepShieldGraceSec = prefs.getInt(KEY_SLEEP_GRACE, 60),
            autoStartOnBoot = prefs.getBoolean(KEY_AUTO_START, false),
            retentionHours = prefs.getInt(KEY_RETENTION_HOURS, 24)
        )
    }

    fun updateSettings(transform: (FirewallSettings) -> FirewallSettings) {
        val next = transform(_settings.value)
        _settings.value = next
        prefs.edit()
            .putInt(KEY_ENGINE_MODE, next.engineMode.code)
            .putBoolean(KEY_BLOCK_QUIC, next.blockQuic)
            .putBoolean(KEY_SUPPRESS_AAAA, next.suppressIpv6Aaaa)
            .putBoolean(KEY_STRICT_DNS, next.strictDnsGuard)
            .putInt(KEY_DNS_BLOCK_MODE, next.dnsBlockMode.code)
            .putInt(KEY_SHIELD_MASK, next.shieldMask)
            .putString(KEY_UPSTREAM_MODE, next.upstreamDnsMode.name)
            .putString(KEY_CUSTOM_DNS, next.customUpstreamDns)
            .putBoolean(KEY_SLEEP_ENABLED, next.sleepShieldEnabled)
            .putInt(KEY_SLEEP_GRACE, next.sleepShieldGraceSec)
            .putBoolean(KEY_AUTO_START, next.autoStartOnBoot)
            .putInt(KEY_RETENTION_HOURS, next.retentionHours)
            .apply()
    }

    private fun readAllAppRules(): Map<Int, AppRuleFlags> {
        val raw = prefs.getString(KEY_APP_RULES, "") ?: ""
        if (raw.isEmpty()) return emptyMap()
        val out = HashMap<Int, AppRuleFlags>()
        for (entry in raw.split(';')) {
            val idx = entry.indexOf(':')
            if (idx <= 0) continue
            val uid = entry.substring(0, idx).toIntOrNull() ?: continue
            val mask = entry.substring(idx + 1).toIntOrNull() ?: continue
            if (mask != 0) out[uid] = AppRuleFlags.fromBitmask(mask)
        }
        return out
    }

    fun setAppRule(uid: Int, flags: AppRuleFlags) {
        val prev = _appRules.value[uid] ?: AppRuleFlags()
        val next = _appRules.value.toMutableMap()
        val mask = flags.toBitmask().toInt() and 0xFF
        if (mask == 0) next.remove(uid) else next[uid] = flags
        _appRules.value = next
        val encoded = next.entries.joinToString(";") { "${it.key}:${it.value.toBitmask().toInt() and 0xFF}" }
        prefs.edit().putString(KEY_APP_RULES, encoded).apply()

        if (!prev.observeMode && flags.observeMode) {
            setObserveStartTime(uid, System.currentTimeMillis())
        } else if (prev.observeMode && !flags.observeMode) {
            setObserveStartTime(uid, null)
        }
    }

    fun hasExplicitAppRule(uid: Int): Boolean = _appRules.value.containsKey(uid)

    private fun readObserveStarts(): Map<Int, Long> {
        val raw = prefs.getString(KEY_OBSERVE_STARTS, "") ?: ""
        if (raw.isEmpty()) return emptyMap()
        val out = HashMap<Int, Long>()
        for (entry in raw.split(';')) {
            val idx = entry.indexOf(':')
            if (idx <= 0) continue
            val uid = entry.substring(0, idx).toIntOrNull() ?: continue
            val ts = entry.substring(idx + 1).toLongOrNull() ?: continue
            out[uid] = ts
        }
        return out
    }

    private fun setObserveStartTime(uid: Int, tsMs: Long?) {
        val next = _observeStartTimes.value.toMutableMap()
        if (tsMs == null) next.remove(uid) else next[uid] = tsMs
        _observeStartTimes.value = next
        val encoded = next.entries.joinToString(";") { "${it.key}:${it.value}" }
        prefs.edit().putString(KEY_OBSERVE_STARTS, encoded).apply()
    }

    private fun readBreakGlass(): List<BreakGlassEntry> {
        val raw = prefs.getString(KEY_BREAK_GLASS, "") ?: ""
        if (raw.isEmpty()) return emptyList()
        val now = System.currentTimeMillis()
        val out = mutableListOf<BreakGlassEntry>()
        for (line in raw.split('\n')) {
            val parts = line.split('|')
            if (parts.size != 4) continue
            val uid = parts[0].toIntOrNull() ?: continue
            val domain = parts[1]
            val label = parts[2]
            val exp = parts[3].toLongOrNull() ?: continue
            if (exp > now) out.add(BreakGlassEntry(uid, domain, label, exp))
        }
        return out
    }

    fun addBreakGlass(uid: Int, domain: String, label: String, durationMs: Long = 10 * 60_000L) {
        val normDom = if (domain.isBlank()) "" else (HostsParser.normalizeDomain(domain) ?: domain.lowercase())
        val now = System.currentTimeMillis()
        val next = _breakGlass.value
            .filterNot { it.expiresAtMs <= now || (it.uid == uid && it.domain == normDom) }
            .toMutableList()
        next.add(BreakGlassEntry(uid, normDom, label.replace('|', ' '), now + durationMs))
        _breakGlass.value = next
        persistBreakGlass(next)
    }

    fun removeBreakGlass(entry: BreakGlassEntry) {
        val next = _breakGlass.value.filterNot { it.uid == entry.uid && it.domain == entry.domain }
        _breakGlass.value = next
        persistBreakGlass(next)
    }

    fun purgeExpiredBreakGlass(nowMs: Long = System.currentTimeMillis()): Boolean {
        val cur = _breakGlass.value
        val active = cur.filter { it.expiresAtMs > nowMs }
        if (active.size == cur.size) return false
        _breakGlass.value = active
        persistBreakGlass(active)
        return true
    }

    private fun persistBreakGlass(list: List<BreakGlassEntry>) {
        val raw = list.joinToString("\n") { "${it.uid}|${it.domain}|${it.label}|${it.expiresAtMs}" }
        prefs.edit().putString(KEY_BREAK_GLASS, raw).apply()
    }

    private fun readStringSet(key: String): Set<String> =
        prefs.getStringSet(key, emptySet())?.toSortedSet() ?: emptySet()

    fun addGlobalAllow(domain: String) {
        val norm = HostsParser.normalizeDomain(domain) ?: return
        val allow = _globalAllowlist.value.toMutableSet().apply { add(norm) }.toSortedSet()
        val block = _globalBlocklist.value.toMutableSet().apply { remove(norm) }.toSortedSet()
        _globalAllowlist.value = allow
        _globalBlocklist.value = block
        prefs.edit().putStringSet(KEY_ALLOWLIST, allow).putStringSet(KEY_BLOCKLIST, block).apply()
        recomputeFalsePositiveSuggestions()
    }

    fun removeGlobalAllow(domain: String) {
        val next = _globalAllowlist.value.toMutableSet().apply { remove(domain) }.toSortedSet()
        _globalAllowlist.value = next
        prefs.edit().putStringSet(KEY_ALLOWLIST, next).apply()
    }

    fun addGlobalBlock(domain: String) {
        val norm = HostsParser.normalizeDomain(domain) ?: return
        val block = _globalBlocklist.value.toMutableSet().apply { add(norm) }.toSortedSet()
        val allow = _globalAllowlist.value.toMutableSet().apply { remove(norm) }.toSortedSet()
        _globalBlocklist.value = block
        _globalAllowlist.value = allow
        prefs.edit().putStringSet(KEY_BLOCKLIST, block).putStringSet(KEY_ALLOWLIST, allow).apply()
    }

    fun removeGlobalBlock(domain: String) {
        val next = _globalBlocklist.value.toMutableSet().apply { remove(domain) }.toSortedSet()
        _globalBlocklist.value = next
        prefs.edit().putStringSet(KEY_BLOCKLIST, next).apply()
    }

    private fun readAppDomainRules(): List<AppDomainRule> {
        val raw = prefs.getString(KEY_APP_DOMAIN_RULES, "") ?: ""
        if (raw.isEmpty()) return emptyList()
        val out = mutableListOf<AppDomainRule>()
        for (line in raw.split('\n')) {
            val parts = line.split('|')
            if (parts.size < 3) continue
            val uid = parts[0].toIntOrNull() ?: continue
            val isAllow = parts[1] == "1"
            val dom = HostsParser.normalizeDomain(parts[2]) ?: continue
            val isSelfHealed = parts.getOrNull(3) == "1"
            out.add(AppDomainRule(uid, dom, isAllow, isSelfHealed))
        }
        return out
    }

    fun setAppDomainRule(uid: Int, domain: String, isAllow: Boolean, isSelfHealed: Boolean = false) {
        val norm = HostsParser.normalizeDomain(domain) ?: return
        val next = _appDomainRules.value.filterNot { it.uid == uid && it.domain == norm }.toMutableList()
        next.add(AppDomainRule(uid, norm, isAllow, isSelfHealed))
        _appDomainRules.value = next
        persistAppDomainRules(next)
    }

    fun removeAppDomainRule(uid: Int, domain: String) {
        val next = _appDomainRules.value.filterNot { it.uid == uid && it.domain == domain }
        _appDomainRules.value = next
        persistAppDomainRules(next)
    }

    private fun persistAppDomainRules(rules: List<AppDomainRule>) {
        val raw = rules.joinToString("\n") {
            "${it.uid}|${if (it.isAllow) "1" else "0"}|${it.domain}|${if (it.isSelfHealed) "1" else "0"}"
        }
        prefs.edit().putString(KEY_APP_DOMAIN_RULES, raw).apply()
    }

    // Local self-learning scoped exception ledger (never globalizes automatically)
    private fun readScopedRepairs(): List<ScopedRepairEntry> {
        val raw = prefs.getString(KEY_SCOPED_REPAIRS, "") ?: ""
        if (raw.isEmpty()) return emptyList()
        val out = mutableListOf<ScopedRepairEntry>()
        for (line in raw.split('\n')) {
            val p = line.split('|')
            if (p.size != 5) continue
            val uid = p[1].toIntOrNull() ?: continue
            val ts = p[4].toLongOrNull() ?: continue
            out.add(ScopedRepairEntry(p[0], uid, p[2], p[3], ts))
        }
        return out
    }

    fun recordScopedRepair(packageName: String, uid: Int, domain: String, reason: String) {
        val norm = HostsParser.normalizeDomain(domain) ?: return
        val safePkg = packageName.replace('|', '_').ifEmpty { "uid:$uid" }
        val safeReason = reason.replace('|', ' ')
        val next = _scopedRepairs.value
            .filterNot { it.packageName == safePkg && it.domain == norm }
            .toMutableList()
        next.add(ScopedRepairEntry(safePkg, uid, norm, safeReason, System.currentTimeMillis()))
        val trimmed = if (next.size > 300) next.takeLast(300) else next
        _scopedRepairs.value = trimmed
        val encoded = trimmed.joinToString("\n") {
            "${it.packageName}|${it.uid}|${it.domain}|${it.reason}|${it.timestampMs}"
        }
        prefs.edit().putString(KEY_SCOPED_REPAIRS, encoded).apply()
        recomputeFalsePositiveSuggestions()
    }

    fun dismissFalsePositiveSuggestion(domain: String) {
        val dismissed = readStringSet(KEY_DISMISSED_FP).toMutableSet().apply { add(domain) }
        prefs.edit().putStringSet(KEY_DISMISSED_FP, dismissed).apply()
        recomputeFalsePositiveSuggestions()
    }

    fun promoteFalsePositiveToGlobalAllow(domain: String) {
        addGlobalAllow(domain)
        dismissFalsePositiveSuggestion(domain)
    }

    private fun recomputeFalsePositiveSuggestions() {
        val allow = _globalAllowlist.value
        val dismissed = readStringSet(KEY_DISMISSED_FP)
        val byDomain = _scopedRepairs.value
            .groupBy { it.domain }
            .mapNotNull { (dom, entries) ->
                if (dom in allow || dom in dismissed) return@mapNotNull null
                val pkgs = entries.map { it.packageName }.distinct()
                if (pkgs.size >= 3) FalsePositiveSuggestion(dom, pkgs.size, pkgs) else null
            }
            .sortedByDescending { it.appCount }
        _falsePositiveSuggestions.value = byDomain
    }

    fun addImportedListName(name: String) {
        val next = _importedListNames.value.toMutableSet().apply { add(name) }.toSortedSet()
        _importedListNames.value = next
        prefs.edit().putStringSet(KEY_IMPORTED_LISTS, next).apply()
    }

    fun removeImportedListName(name: String) {
        val next = _importedListNames.value.toMutableSet().apply { remove(name) }.toSortedSet()
        _importedListNames.value = next
        prefs.edit().putStringSet(KEY_IMPORTED_LISTS, next).apply()
    }

    fun exportRulesJson(): String {
        val s = _settings.value
        val sb = StringBuilder(1024)
        sb.append("{\n")
        sb.append("  \"version\": \"2.0.0\",\n")
        sb.append("  \"engineMode\": \"${s.engineMode.name}\",\n")
        sb.append("  \"blockQuic\": ${s.blockQuic},\n")
        sb.append("  \"suppressIpv6Aaaa\": ${s.suppressIpv6Aaaa},\n")
        sb.append("  \"strictDnsGuard\": ${s.strictDnsGuard},\n")
        sb.append("  \"dnsBlockMode\": \"${s.dnsBlockMode.name}\",\n")
        sb.append("  \"shieldMask\": ${s.shieldMask},\n")
        sb.append("  \"upstreamDnsMode\": \"${s.upstreamDnsMode.name}\",\n")
        sb.append("  \"customUpstreamDns\": \"${jsonEsc(s.customUpstreamDns)}\",\n")
        sb.append("  \"sleepShieldEnabled\": ${s.sleepShieldEnabled},\n")
        sb.append("  \"sleepShieldGraceSec\": ${s.sleepShieldGraceSec},\n")
        sb.append("  \"globalAllowlist\": [")
        sb.append(_globalAllowlist.value.joinToString(",") { "\"${jsonEsc(it)}\"" })
        sb.append("],\n")
        sb.append("  \"globalBlocklist\": [")
        sb.append(_globalBlocklist.value.joinToString(",") { "\"${jsonEsc(it)}\"" })
        sb.append("],\n")
        sb.append("  \"appRules\": {")
        sb.append(_appRules.value.entries.joinToString(",") { "\"${it.key}\":${it.value.toBitmask().toInt() and 0xFF}" })
        sb.append("},\n")
        sb.append("  \"appDomainRules\": [")
        sb.append(_appDomainRules.value.joinToString(",") {
            "{\"uid\":${it.uid},\"domain\":\"${jsonEsc(it.domain)}\",\"allow\":${it.isAllow},\"selfHealed\":${it.isSelfHealed}}"
        })
        sb.append("],\n")
        sb.append("  \"scopedRepairs\": [")
        sb.append(_scopedRepairs.value.joinToString(",") {
            "{\"pkg\":\"${jsonEsc(it.packageName)}\",\"uid\":${it.uid},\"domain\":\"${jsonEsc(it.domain)}\",\"reason\":\"${jsonEsc(it.reason)}\",\"ts\":${it.timestampMs}}"
        })
        sb.append("]\n}\n")
        return sb.toString()
    }

    companion object {
        private const val PREFS_NAME = "netpulse_prefs"
        private const val KEY_ENABLED = "fw_enabled"
        private const val KEY_AUTO_PROTECT_INIT = "auto_protect_init_v2"
        private const val KEY_ENGINE_MODE = "engine_mode"
        private const val KEY_BLOCK_QUIC = "block_quic"
        private const val KEY_SUPPRESS_AAAA = "suppress_ipv6_aaaa"
        private const val KEY_STRICT_DNS = "strict_dns_guard"
        private const val KEY_DNS_BLOCK_MODE = "dns_block_mode"
        private const val KEY_SHIELD_MASK = "shield_mask"
        private const val KEY_UPSTREAM_MODE = "upstream_dns_mode"
        private const val KEY_CUSTOM_DNS = "custom_upstream_dns"
        private const val KEY_SLEEP_ENABLED = "sleep_enabled"
        private const val KEY_SLEEP_GRACE = "sleep_grace_sec"
        private const val KEY_AUTO_START = "auto_start"
        private const val KEY_RETENTION_HOURS = "retention_hours"
        private const val KEY_APP_RULES = "app_rules"
        private const val KEY_OBSERVE_STARTS = "observe_starts"
        private const val KEY_BREAK_GLASS = "break_glass"
        private const val KEY_ALLOWLIST = "global_allow"
        private const val KEY_BLOCKLIST = "global_block"
        private const val KEY_APP_DOMAIN_RULES = "app_domain_rules"
        private const val KEY_SCOPED_REPAIRS = "scoped_repairs"
        private const val KEY_DISMISSED_FP = "dismissed_fp_suggestions"
        private const val KEY_IMPORTED_LISTS = "imported_lists"

        fun jsonEsc(s: String): String = buildString(s.length) {
            for (c in s) {
                when (c) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> append(c)
                }
            }
        }
    }
}
