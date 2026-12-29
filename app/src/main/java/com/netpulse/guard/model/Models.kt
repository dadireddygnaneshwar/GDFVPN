package com.netpulse.guard.model

import android.net.Network

enum class FirewallMode(val code: Int, val label: String) {
    FULL_FIREWALL(0, "Full Engine"),
    ECO_DNS_ONLY(1, "Eco DNS"),
    LITE_BLACKHOLE(2, "Lite Blackhole");

    companion object {
        fun fromCode(code: Int): FirewallMode = when (code) {
            ECO_DNS_ONLY.code -> ECO_DNS_ONLY
            LITE_BLACKHOLE.code -> LITE_BLACKHOLE
            else -> FULL_FIREWALL
        }
    }
}

enum class AppSmartProfile(val label: String, val shortLabel: String) {
    SMART_BALANCED("Smart Balanced", "Smart"),
    TRANSPARENT("Transparent (Banking)", "Pass"),
    STRICT_PRIVACY("Strict Privacy", "Strict"),
    OFFLINE_JAIL("Offline Jail", "Jail")
}

enum class DnsBlockMode(val code: Int, val label: String) {
    ZERO_IP(0, "0.0.0.0 / ::"),
    NXDOMAIN(1, "NXDOMAIN");

    companion object {
        fun fromCode(code: Int): DnsBlockMode =
            if (code == NXDOMAIN.code) NXDOMAIN else ZERO_IP
    }
}

enum class UpstreamDnsMode(val label: String, val ipV4: String?, val ipV6: String?) {
    SYSTEM("System Default", null, null),
    CLOUDFLARE("Cloudflare 1.1.1.1", "1.1.1.1", "2606:4700:4700::1111"),
    QUAD9("Quad9 9.9.9.9", "9.9.9.9", "2620:fe::fe"),
    CUSTOM("Custom IP", null, null)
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
    val systemDnsV4: List<String> = emptyList(),
    val systemDnsV6: List<String> = emptyList(),
    val isPrivateDnsActive: Boolean = false,
    val privateDnsServerName: String? = null,
    val underlyingNetwork: Network? = null
) {
    val systemDnsServers: List<String> get() = systemDnsV4 + systemDnsV6
}

data class AppRuleFlags(
    val blockWifi: Boolean = false,
    val blockCellular: Boolean = false,
    val blockScreenOff: Boolean = false,
    val sleepExempt: Boolean = false,
    val bypassVpn: Boolean = false,
    val observeMode: Boolean = false,
    val strictProfile: Boolean = false,
    val offlineJail: Boolean = false
) {
    fun toBitmask(): Byte {
        var m = 0
        if (blockWifi) m = m or RULE_BLOCK_WIFI
        if (blockCellular) m = m or RULE_BLOCK_CELLULAR
        if (blockScreenOff) m = m or RULE_BLOCK_SCREEN_OFF
        if (sleepExempt) m = m or RULE_SLEEP_EXEMPT
        if (bypassVpn) m = m or RULE_BYPASS_APP
        if (observeMode) m = m or RULE_OBSERVE_MODE
        if (strictProfile) m = m or RULE_STRICT_PROFILE
        if (offlineJail) m = m or RULE_OFFLINE_JAIL
        return m.toByte()
    }

    val smartProfile: AppSmartProfile
        get() = when {
            offlineJail -> AppSmartProfile.OFFLINE_JAIL
            bypassVpn -> AppSmartProfile.TRANSPARENT
            strictProfile -> AppSmartProfile.STRICT_PRIVACY
            else -> AppSmartProfile.SMART_BALANCED
        }

    fun withProfile(profile: AppSmartProfile): AppRuleFlags = when (profile) {
        AppSmartProfile.TRANSPARENT -> copy(
            bypassVpn = true, offlineJail = false, strictProfile = false,
            blockWifi = false, blockCellular = false, blockScreenOff = false
        )
        AppSmartProfile.SMART_BALANCED -> copy(
            bypassVpn = false, offlineJail = false, strictProfile = false
        )
        AppSmartProfile.STRICT_PRIVACY -> copy(
            bypassVpn = false, offlineJail = false, strictProfile = true,
            blockScreenOff = true
        )
        AppSmartProfile.OFFLINE_JAIL -> copy(
            bypassVpn = false, offlineJail = true, strictProfile = false,
            blockWifi = true, blockCellular = true, blockScreenOff = true
        )
    }

    val hasAnyBlock: Boolean get() = offlineJail || blockWifi || blockCellular || blockScreenOff

    companion object {
        const val RULE_BLOCK_WIFI = 1 shl 0
        const val RULE_BLOCK_CELLULAR = 1 shl 1
        const val RULE_BLOCK_SCREEN_OFF = 1 shl 2
        const val RULE_SLEEP_EXEMPT = 1 shl 3
        const val RULE_BYPASS_APP = 1 shl 4
        const val RULE_OBSERVE_MODE = 1 shl 5
        const val RULE_STRICT_PROFILE = 1 shl 6
        const val RULE_OFFLINE_JAIL = 1 shl 7

        fun fromBitmask(mask: Int): AppRuleFlags = AppRuleFlags(
            blockWifi = (mask and RULE_BLOCK_WIFI) != 0,
            blockCellular = (mask and RULE_BLOCK_CELLULAR) != 0,
            blockScreenOff = (mask and RULE_BLOCK_SCREEN_OFF) != 0,
            sleepExempt = (mask and RULE_SLEEP_EXEMPT) != 0,
            bypassVpn = (mask and RULE_BYPASS_APP) != 0,
            observeMode = (mask and RULE_OBSERVE_MODE) != 0,
            strictProfile = (mask and RULE_STRICT_PROFILE) != 0,
            offlineJail = (mask and RULE_OFFLINE_JAIL) != 0
        )
    }
}

data class AppInfo(
    val uid: Int,
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val entityId: Int = 0,
    val entityName: String = "",
    val isCriticalAutoProtected: Boolean = false,
    val isCloudBackup: Boolean = false,
    val isMediaOrComms: Boolean = false
)

data class AppDomainRule(
    val uid: Int,
    val domain: String,
    val isAllow: Boolean,
    val isSelfHealed: Boolean = false
)

data class ScopedRepairEntry(
    val packageName: String,
    val uid: Int,
    val domain: String,
    val reason: String,
    val timestampMs: Long
)

data class FalsePositiveSuggestion(
    val domain: String,
    val appCount: Int,
    val packages: List<String>
)

data class BreakageAlertItem(
    val timestampMs: Long,
    val uid: Int,
    val packageName: String,
    val appName: String,
    val domain: String,
    val kind: Int, // 1=RETRY_STORM, 2=ZERO_PAYLOAD_STALL, 3=HIGH_UPLOAD, 4=STEALTH_BEACON
    val reasonCode: Int,
    val metric: Long
)

data class BreakGlassEntry(
    val uid: Int,       // -1 for global domain
    val domain: String, // empty for full-app bypass
    val label: String,
    val expiresAtMs: Long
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
    val bytes: Long,
    val reasonCode: Int = 0,
    val anomalyFlags: Int = 0,
    val dgaScore: Int = 0,
    val tier: Int = 255,
    val callerEntityId: Int = 0,
    val domainEntityId: Int = 0,
    val asnOrgIdx: Int = 0,
    val asnLabel: String = "",
    val beaconPeriodSec: Int = 0
) {
    val isBlocked: Boolean get() = action != 0
    val isScreenOff: Boolean get() = (flags and 1) != 0
    val isCellular: Boolean get() = (flags and 2) != 0
    val isIpv6: Boolean get() = (flags and 4) != 0
    val isDns: Boolean get() = (flags and 8) != 0
    val isSni: Boolean get() = (flags and 16) != 0
    val isCnameBlock: Boolean get() = (flags and 32) != 0
    val isObserve: Boolean get() = (flags and 64) != 0
    val isSuspectDga: Boolean get() = (anomalyFlags and 1) != 0
    val isStealthBeacon: Boolean get() = (anomalyFlags and 2) != 0
    val isHighUpload: Boolean get() = (anomalyFlags and 4) != 0
    val isFirstParty: Boolean get() = (anomalyFlags and 8) != 0
    val isThirdParty: Boolean get() = (anomalyFlags and 16) != 0
    val isSelfHealed: Boolean get() = (anomalyFlags and 32) != 0
    val isDrainTransfer: Boolean get() = (anomalyFlags and 64) != 0
    val isOsPush: Boolean get() = (anomalyFlags and 128) != 0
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
    val lastSeenMs: Long,
    val ghostScore: Int = 0,
    val isLikelyOsPush: Boolean = false,
    val lastFgAgoMin: Long? = null,
    val topCategory: Int = 0,
    val beaconPeriodSec: Int = 0
)

data class ObserveDomainItem(
    val domain: String,
    val category: Int,
    val attempts: Int
)

data class ObserveReport(
    val uid: Int,
    val coreDomains: List<ObserveDomainItem>,
    val trackerDomains: List<ObserveDomainItem>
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
    val social: Int = 0,
    val malware: Int = 0,
    val imported: Int = 0,
    val tier0: Int = 0,
    val tier1: Int = 0,
    val tier2: Int = 0,
    val tier3: Int = 0,
    val cdnSkip: Int = 0,
    val asnRanges: Int = 0
) {
    val total: Int get() = if (tier0 + tier1 + tier2 + tier3 > 0) tier0 + tier1 + tier2 + tier3 + imported else ads + trackers + oem + social + malware + imported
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
    val activeUdp: Long = 0,
    val firstPartyAllowed: Long = 0,
    val tier0Allowed: Long = 0,
    val dgaFlagged: Long = 0,
    val beaconsDetected: Long = 0
)

data class FirewallSettings(
    val engineMode: FirewallMode = FirewallMode.FULL_FIREWALL,
    val blockQuic: Boolean = false,
    val suppressIpv6Aaaa: Boolean = false, // True dual-stack 5G by default!
    val strictDnsGuard: Boolean = false,
    val dnsBlockMode: DnsBlockMode = DnsBlockMode.ZERO_IP,
    val shieldMask: Int = 0x1F,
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
    CRITICAL("Critical"),
    OBSERVING("Observing"),
    CHATTIEST("Chattiest")
}
