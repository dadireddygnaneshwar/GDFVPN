package com.netpulse.guard.model

enum class FirewallMode(val code: Int, val label: String) {
    FULL_FIREWALL(0, "Full Engine"),
    ECO_DNS_ONLY(1, "Eco DNS");

    companion object {
        fun fromCode(code: Int): FirewallMode =
            if (code == ECO_DNS_ONLY.code) ECO_DNS_ONLY else FULL_FIREWALL
    }
}

enum class DnsBlockMode(val code: Int, val label: String) {
    ZERO_IP(0, "0.0.0.0 / ::"),
    NXDOMAIN(1, "NXDOMAIN");

    companion object {
        fun fromCode(code: Int): DnsBlockMode =
            if (code == NXDOMAIN.code) NXDOMAIN else ZERO_IP
    }
}

enum class UpstreamDnsMode(val label: String, val ip: String?) {
    SYSTEM("System Default", null),
    CLOUDFLARE("Cloudflare 1.1.1.1", "1.1.1.1"),
    QUAD9("Quad9 9.9.9.9", "9.9.9.9"),
    CUSTOM("Custom IP", null)
}

enum class NetworkKind(val code: Int, val label: String) {
    OFFLINE(0, "Offline"),
    WIFI(1, "Wi-Fi"),
    CELLULAR(2, "Mobile Data")
}

data class NetworkSnapshot(
    val kind: NetworkKind = NetworkKind.OFFLINE,
    val label: String = "Offline",
    val isMetered: Boolean = false,
    val isRoaming: Boolean = false,
    val systemDnsServers: List<String> = emptyList(),
    val isPrivateDnsActive: Boolean = false,
    val privateDnsServerName: String? = null
)

data class AppRuleFlags(
    val blockWifi: Boolean = false,
    val blockCellular: Boolean = false,
    val blockScreenOff: Boolean = false,
    val sleepExempt: Boolean = false,
    val bypassVpn: Boolean = false
) {
    fun toBitmask(): Byte {
        var m = 0
        if (blockWifi) m = m or RULE_BLOCK_WIFI
        if (blockCellular) m = m or RULE_BLOCK_CELLULAR
        if (blockScreenOff) m = m or RULE_BLOCK_SCREEN_OFF
        if (sleepExempt) m = m or RULE_SLEEP_EXEMPT
        if (bypassVpn) m = m or RULE_BYPASS_APP
        return m.toByte()
    }

    val hasAnyBlock: Boolean get() = blockWifi || blockCellular || blockScreenOff

    companion object {
        const val RULE_BLOCK_WIFI = 1 shl 0
        const val RULE_BLOCK_CELLULAR = 1 shl 1
        const val RULE_BLOCK_SCREEN_OFF = 1 shl 2
        const val RULE_SLEEP_EXEMPT = 1 shl 3
        const val RULE_BYPASS_APP = 1 shl 4

        fun fromBitmask(mask: Int): AppRuleFlags = AppRuleFlags(
            blockWifi = (mask and RULE_BLOCK_WIFI) != 0,
            blockCellular = (mask and RULE_BLOCK_CELLULAR) != 0,
            blockScreenOff = (mask and RULE_BLOCK_SCREEN_OFF) != 0,
            sleepExempt = (mask and RULE_SLEEP_EXEMPT) != 0,
            bypassVpn = (mask and RULE_BYPASS_APP) != 0
        )
    }
}

data class AppInfo(
    val uid: Int,
    val packageName: String,
    val label: String,
    val isSystem: Boolean
)

data class AppDomainRule(
    val uid: Int,
    val domain: String,
    val isAllow: Boolean
)

data class RadarEvent(
    val id: Long = 0,
    val timestampMs: Long,
    val uid: Int,
    val packageName: String,
    val appName: String,
    val domain: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val protocol: Int,
    val action: Int,
    val category: Int,
    val flags: Int,
    val bytes: Long
) {
    val isBlocked: Boolean get() = action != 0
    val isScreenOff: Boolean get() = (flags and 1) != 0
    val isCellular: Boolean get() = (flags and 2) != 0
    val isIpv6: Boolean get() = (flags and 4) != 0
    val isDns: Boolean get() = (flags and 8) != 0
    val isSni: Boolean get() = (flags and 16) != 0
    val displayHost: String get() = domain.ifEmpty { dstIp }
    val protocolLabel: String
        get() = when (protocol) {
            6 -> "TCP"
            17 -> "UDP"
            else -> "P$protocol"
        }
}

data class GhostPingSummary(
    val uid: Int,
    val packageName: String,
    val appName: String,
    val domain: String,
    val attempts: Int,
    val blockedCount: Int,
    val totalBytes: Long,
    val lastSeenMs: Long
)

data class AppDomainStats(
    val domain: String,
    val attempts: Int,
    val blockedCount: Int,
    val bytes: Long,
    val lastSeenMs: Long
)

data class AppTrafficBreakdown(
    val uid: Int,
    val totalFlows: Int,
    val blockedFlows: Int,
    val ghostPings: Int,
    val wifiBytes: Long,
    val mobileBytes: Long,
    val domains: List<AppDomainStats>
)

data class SparklineBucket(
    val allowed: Int,
    val blocked: Int
)

data class ShieldCounts(
    val ads: Int = 0,
    val trackers: Int = 0,
    val oem: Int = 0,
    val malware: Int = 0,
    val imported: Int = 0
) {
    val total: Int get() = ads + trackers + oem + malware + imported
}

data class EngineStatsSnapshot(
    val isRunning: Boolean = false,
    val loadedDomains: Int = 0,
    val packetsIn: Long = 0,
    val packetsOut: Long = 0,
    val bytesAllowed: Long = 0,
    val bytesBlocked: Long = 0,
    val allowedFlows: Long = 0,
    val blockedFlows: Long = 0,
    val ghostPings: Long = 0,
    val dnsBlocked: Long = 0,
    val sniBlocked: Long = 0,
    val activeTcp: Long = 0,
    val activeUdp: Long = 0
)

data class FirewallSettings(
    val engineMode: FirewallMode = FirewallMode.FULL_FIREWALL,
    val blockQuic: Boolean = true,
    val blockIpv6Leaks: Boolean = true,
    val dnsBlockMode: DnsBlockMode = DnsBlockMode.ZERO_IP,
    val shieldMask: Int = 0x0F, // Ads + Trackers + OEM + Malware enabled
    val upstreamDnsMode: UpstreamDnsMode = UpstreamDnsMode.SYSTEM,
    val customUpstreamDns: String = "9.9.9.9",
    val sleepShieldEnabled: Boolean = false,
    val sleepShieldGraceSec: Int = 60,
    val autoStartOnBoot: Boolean = false,
    val retentionHours: Int = 24
)

enum class RadarFilter(val label: String) {
    ALL("All"),
    BLOCKED("Blocked"),
    SCREEN_OFF("Screen-Off Only"),
    TRACKERS("Trackers")
}

enum class AppsFilter(val label: String) {
    USER("User Apps"),
    SYSTEM("System Apps"),
    BLOCKED("Blocked"),
    CHATTIEST("Chattiest in Background")
}
