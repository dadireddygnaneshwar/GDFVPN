package com.netpulse.guard.data

import android.content.Context
import android.content.SharedPreferences
import com.netpulse.guard.model.AppDomainRule
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.model.DnsBlockMode
import com.netpulse.guard.model.FirewallMode
import com.netpulse.guard.model.FirewallSettings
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

    private val _importedListNames = MutableStateFlow(readStringSet(KEY_IMPORTED_LISTS))
    val importedListNames: StateFlow<Set<String>> = _importedListNames.asStateFlow()

    var wasFirewallEnabled: Boolean
        get() = prefs.getBoolean(KEY_ENABLED, false)
        set(value) = prefs.edit().putBoolean(KEY_ENABLED, value).apply()

    private fun readSettings(): FirewallSettings {
        val dnsModeName = prefs.getString(KEY_UPSTREAM_MODE, UpstreamDnsMode.SYSTEM.name)
        val dnsMode = runCatching { UpstreamDnsMode.valueOf(dnsModeName ?: "") }
            .getOrDefault(UpstreamDnsMode.SYSTEM)
        return FirewallSettings(
            engineMode = FirewallMode.fromCode(prefs.getInt(KEY_ENGINE_MODE, 0)),
            blockQuic = prefs.getBoolean(KEY_BLOCK_QUIC, true),
            blockIpv6Leaks = prefs.getBoolean(KEY_BLOCK_IPV6, true),
            dnsBlockMode = DnsBlockMode.fromCode(prefs.getInt(KEY_DNS_BLOCK_MODE, 0)),
            shieldMask = prefs.getInt(KEY_SHIELD_MASK, 0x0F),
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
            .putBoolean(KEY_BLOCK_IPV6, next.blockIpv6Leaks)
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
        val next = _appRules.value.toMutableMap()
        val mask = flags.toBitmask().toInt() and 0xFF
        if (mask == 0) next.remove(uid) else next[uid] = flags
        _appRules.value = next
        val encoded = next.entries.joinToString(";") { "${it.key}:${it.value.toBitmask().toInt() and 0xFF}" }
        prefs.edit().putString(KEY_APP_RULES, encoded).apply()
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
            if (parts.size != 3) continue
            val uid = parts[0].toIntOrNull() ?: continue
            val isAllow = parts[1] == "1"
            val dom = HostsParser.normalizeDomain(parts[2]) ?: continue
            out.add(AppDomainRule(uid, dom, isAllow))
        }
        return out
    }

    fun setAppDomainRule(uid: Int, domain: String, isAllow: Boolean) {
        val norm = HostsParser.normalizeDomain(domain) ?: return
        val next = _appDomainRules.value.filterNot { it.uid == uid && it.domain == norm }.toMutableList()
        next.add(AppDomainRule(uid, norm, isAllow))
        _appDomainRules.value = next
        persistAppDomainRules(next)
    }

    fun removeAppDomainRule(uid: Int, domain: String) {
        val next = _appDomainRules.value.filterNot { it.uid == uid && it.domain == domain }
        _appDomainRules.value = next
        persistAppDomainRules(next)
    }

    private fun persistAppDomainRules(rules: List<AppDomainRule>) {
        val raw = rules.joinToString("\n") { "${it.uid}|${if (it.isAllow) "1" else "0"}|${it.domain}" }
        prefs.edit().putString(KEY_APP_DOMAIN_RULES, raw).apply()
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
        sb.append("  \"engineMode\": \"${s.engineMode.name}\",\n")
        sb.append("  \"blockQuic\": ${s.blockQuic},\n")
        sb.append("  \"blockIpv6Leaks\": ${s.blockIpv6Leaks},\n")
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
            "{\"uid\":${it.uid},\"domain\":\"${jsonEsc(it.domain)}\",\"allow\":${it.isAllow}}"
        })
        sb.append("]\n}\n")
        return sb.toString()
    }

    companion object {
        private const val PREFS_NAME = "netpulse_prefs"
        private const val KEY_ENABLED = "fw_enabled"
        private const val KEY_ENGINE_MODE = "engine_mode"
        private const val KEY_BLOCK_QUIC = "block_quic"
        private const val KEY_BLOCK_IPV6 = "block_ipv6"
        private const val KEY_DNS_BLOCK_MODE = "dns_block_mode"
        private const val KEY_SHIELD_MASK = "shield_mask"
        private const val KEY_UPSTREAM_MODE = "upstream_dns_mode"
        private const val KEY_CUSTOM_DNS = "custom_upstream_dns"
        private const val KEY_SLEEP_ENABLED = "sleep_enabled"
        private const val KEY_SLEEP_GRACE = "sleep_grace_sec"
        private const val KEY_AUTO_START = "auto_start"
        private const val KEY_RETENTION_HOURS = "retention_hours"
        private const val KEY_APP_RULES = "app_rules"
        private const val KEY_ALLOWLIST = "global_allow"
        private const val KEY_BLOCKLIST = "global_block"
        private const val KEY_APP_DOMAIN_RULES = "app_domain_rules"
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
