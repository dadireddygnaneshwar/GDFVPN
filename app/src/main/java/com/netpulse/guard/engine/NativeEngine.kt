package com.netpulse.guard.engine

import android.content.Context
import com.netpulse.guard.model.BreakageAlertItem
import com.netpulse.guard.model.RadarEvent
import com.netpulse.guard.service.NetPulseVpnService
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap

object NativeEngine {
    const val MODE_FULL_FIREWALL = 0
    const val MODE_ECO_DNS_ONLY = 1
    const val MODE_LITE_BLACKHOLE = 2

    const val NET_OFFLINE = 0
    const val NET_WIFI = 1
    const val NET_CELLULAR = 2

    const val CAT_ADS = 1 shl 0
    const val CAT_TRACKERS = 1 shl 1
    const val CAT_OEM = 1 shl 2
    const val CAT_MALWARE = 1 shl 3
    const val CAT_SOCIAL = 1 shl 4
    const val CAT_USER_BLOCK = 1 shl 5
    const val CAT_USER_ALLOW = 1 shl 6
    const val SHIELD_ALL_MASK = 0x1F

    const val PKG_FLAG_PREFIX = 1 shl 0
    const val PKG_FLAG_CRITICAL = 1 shl 1
    const val PKG_FLAG_CLOUD_BACKUP = 1 shl 2
    const val PKG_FLAG_MEDIA_COMMS = 1 shl 3

    const val ACTION_ALLOWED = 0
    const val ACTION_BLOCKED_APP_WIFI = 1
    const val ACTION_BLOCKED_APP_CELL = 2
    const val ACTION_BLOCKED_APP_SCREEN_OFF = 3
    const val ACTION_BLOCKED_SLEEP_SHIELD = 4
    const val ACTION_BLOCKED_DNS_DOMAIN = 5
    const val ACTION_BLOCKED_SNI_DOMAIN = 6
    const val ACTION_BLOCKED_QUIC = 7
    const val ACTION_BLOCKED_IPV6_LEAK = 8
    const val ACTION_BLOCKED_APP_DOMAIN = 9
    const val ACTION_BLOCKED_STRICT_DNS = 10
    const val ACTION_BLOCKED_DGA = 11
    const val ACTION_BLOCKED_TIER3_STRICT = 12

    const val REASON_NONE = 0
    const val REASON_ALLOWED_NORMAL = 1
    const val REASON_TIER0_CRITICAL_ALLOW = 2
    const val REASON_FIRST_PARTY_SAFE = 3
    const val REASON_TIER1_PURE_AD = 4
    const val REASON_TIER2_THIRD_PARTY = 5
    const val REASON_TIER3_STRICT = 6
    const val REASON_CNAME_CLOAK = 7
    const val REASON_SELF_HEALED = 8
    const val REASON_APP_POLICY = 9
    const val REASON_USER_BLOCK = 10
    const val REASON_USER_ALLOW = 11
    const val REASON_QUIC_DOWNGRADE = 12
    const val REASON_STRICT_DNS = 13
    const val REASON_DRAIN_SURVIVED = 14
    const val REASON_SLEEP_MEDIA_SAFE = 15
    const val REASON_SLEEP_CALL_SAFE = 16
    const val REASON_SUSPECT_DGA = 17
    const val REASON_STEALTH_BEACON = 18
    const val REASON_HIGH_UPLOAD = 19
    const val REASON_OBSERVE_ONLY = 20

    const val ALERT_RETRY_STORM = 1
    const val ALERT_ZERO_PAYLOAD_STALL = 2
    const val ALERT_HIGH_UPLOAD_ANOMALY = 3
    const val ALERT_STEALTH_BEACON = 4

    const val EVENT_RECORD_SIZE = 208
    const val ALERT_RECORD_SIZE = 160

    private var loaded = false
    private var brainMapped = false
    private val ipScratch = ByteArray(40)
    private val domScratch = ByteArray(140)
    private val asnLabelCache = ConcurrentHashMap<Int, String>()

    @Synchronized
    fun ensureLoaded(): Boolean {
        if (loaded) return true
        return try {
            System.loadLibrary("netpulse_native")
            loaded = true
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    @Synchronized
    fun ensureBrainMapped(context: Context): Boolean {
        if (!ensureLoaded()) return false
        if (brainMapped) return true
        return runCatching {
            val am = context.applicationContext.assets
            am.openFd("rules_tiered.bin").use { rFd ->
                am.openFd("entity_graph.bin").use { eFd ->
                    am.openFd("asn_ip.bin").use { aFd ->
                        val ok = nativeMapBrainAssets(
                            rFd.parcelFileDescriptor.fd, rFd.startOffset, rFd.length,
                            eFd.parcelFileDescriptor.fd, eFd.startOffset, eFd.length,
                            aFd.parcelFileDescriptor.fd, aFd.startOffset, aFd.length
                        )
                        brainMapped = ok
                        ok
                    }
                }
            }
        }.getOrDefault(false)
    }

    external fun nativeMapBrainAssets(
        rulesFd: Int, rulesOff: Long, rulesLen: Long,
        entFd: Int, entOff: Long, entLen: Long,
        asnFd: Int, asnOff: Long, asnLen: Long
    ): Boolean

    external fun nativeGetEntityInfoForPkg(pkgName: String): Int
    external fun nativeGetEntityName(entityId: Int): String
    external fun nativeGetAsnLabel(orgIdx: Int): String
    external fun nativeGetAsnCategory(orgIdx: Int): Int
    external fun nativeGetBrainCounts(): IntArray

    external fun nativeStart(tunFd: Int, mode: Int, selfUid: Int, vpnService: NetPulseVpnService): Boolean
    external fun nativeStop()
    external fun nativeIsRunning(): Boolean
    external fun nativeSetNetworkState(networkType: Int, upstreamDnsV4: String, upstreamDnsV6: String)
    external fun nativeSetScreenState(isScreenOff: Boolean, sleepShieldActive: Boolean)
    external fun nativeSetActivityState(mediaActive: Boolean, mediaUid: Int, callActive: Boolean, callUid: Int)
    external fun nativeSetForegroundUid(uid: Int)
    external fun nativeSetConfig(
        blockQuic: Boolean,
        suppressIpv6Aaaa: Boolean,
        strictDnsGuard: Boolean,
        dnsBlockMode: Int,
        shieldMask: Int
    )
    external fun nativeResetStagingRules()
    external fun nativeAddBlocklistGzBytes(gzBytes: ByteArray, categoryBit: Int): Int
    external fun nativeAddBlocklistTextBytes(textBytes: ByteArray, categoryBit: Int): Int
    external fun nativeAddDomains(domains: Array<String>, categoryBit: Int): Int
    external fun nativeAddAppDomainRule(uid: Int, domain: String, isAllow: Boolean, isSelfHealed: Boolean)
    external fun nativeAddStagingAppMeta(uid: Int, entityId: Int, pkgFlags: Int, pkgName: String)
    external fun nativeSetStagingAppRules(uids: IntArray, flags: ByteArray)
    external fun nativeCommitRules(): Int
    external fun nativeUpdateAppRulesLive(uids: IntArray, flags: ByteArray)
    external fun nativeDrainEventsInto(directBuffer: ByteBuffer): Int
    external fun nativeDrainAlertsInto(directBuffer: ByteBuffer): Int
    external fun nativeGetStats(outStats: LongArray)

    fun asnLabelCached(orgIdx: Int): String {
        if (orgIdx <= 0 || !brainMapped) return ""
        return asnLabelCache.getOrPut(orgIdx) {
            runCatching { nativeGetAsnLabel(orgIdx) }.getOrDefault("")
        }
    }

    fun entityNameSafe(entityId: Int): String {
        if (entityId <= 0 || !brainMapped) return ""
        return runCatching { nativeGetEntityName(entityId) }.getOrDefault("")
    }

    fun decodeEventBuffer(
        buf: ByteBuffer,
        count: Int,
        resolveApp: (Int) -> Pair<String, String>
    ): List<RadarEvent> {
        if (count <= 0) return emptyList()
        buf.order(ByteOrder.nativeOrder())
        buf.position(0)
        val result = ArrayList<RadarEvent>(count)

        synchronized(ipScratch) {
            for (i in 0 until count) {
                val base = i * EVENT_RECORD_SIZE
                val tsMs = buf.getLong(base)
                val uid = buf.getInt(base + 8)
                val bytes = buf.getInt(base + 12).toLong() and 0xFFFFFFFFL
                val srcPort = buf.getShort(base + 16).toInt() and 0xFFFF
                val dstPort = buf.getShort(base + 18).toInt() and 0xFFFF
                val proto = buf.get(base + 20).toInt() and 0xFF
                val action = buf.get(base + 21).toInt() and 0xFF
                val category = buf.get(base + 22).toInt() and 0xFF
                val flags = buf.get(base + 23).toInt() and 0xFF

                buf.position(base + 24)
                buf.get(ipScratch, 0, 40)
                val ipLen = ipScratch.indexOf(0.toByte()).let { if (it < 0) 40 else it }
                val dstIp = String(ipScratch, 0, ipLen, Charsets.US_ASCII)

                buf.position(base + 64)
                buf.get(domScratch, 0, 128)
                val domLen = domScratch.indexOf(0.toByte()).let { if (it < 0) 128 else it }
                val domain = String(domScratch, 0, domLen, Charsets.US_ASCII)

                val reasonCode = buf.get(base + 192).toInt() and 0xFF
                val anomalyFlags = buf.get(base + 193).toInt() and 0xFF
                val dgaScore = buf.get(base + 194).toInt() and 0xFF
                val tier = buf.get(base + 195).toInt() and 0xFF
                val callerEntityId = buf.getShort(base + 196).toInt() and 0xFFFF
                val domainEntityId = buf.getShort(base + 198).toInt() and 0xFFFF
                val asnOrgIdx = buf.getShort(base + 200).toInt() and 0xFFFF
                val beaconPeriodSec = buf.getShort(base + 202).toInt() and 0xFFFF

                val (pkg, appName) = resolveApp(uid)
                result.add(
                    RadarEvent(
                        timestampMs = tsMs,
                        uid = uid,
                        packageName = pkg,
                        appName = appName,
                        domain = domain,
                        dstIp = dstIp,
                        srcPort = srcPort,
                        dstPort = dstPort,
                        protocol = proto,
                        action = action,
                        category = category,
                        flags = flags,
                        bytes = bytes,
                        reasonCode = reasonCode,
                        anomalyFlags = anomalyFlags,
                        dgaScore = dgaScore,
                        tier = tier,
                        callerEntityId = callerEntityId,
                        domainEntityId = domainEntityId,
                        asnOrgIdx = asnOrgIdx,
                        asnLabel = asnLabelCached(asnOrgIdx),
                        beaconPeriodSec = beaconPeriodSec
                    )
                )
            }
        }
        return result
    }

    fun decodeAlertBuffer(
        buf: ByteBuffer,
        count: Int,
        resolveApp: (Int) -> Pair<String, String>
    ): List<BreakageAlertItem> {
        if (count <= 0) return emptyList()
        buf.order(ByteOrder.nativeOrder())
        val out = ArrayList<BreakageAlertItem>(count)
        synchronized(ipScratch) {
            for (i in 0 until count) {
                val base = i * ALERT_RECORD_SIZE
                val tsMs = buf.getLong(base)
                val uid = buf.getInt(base + 8)
                val metric = buf.getInt(base + 12).toLong() and 0xFFFFFFFFL
                val kind = buf.get(base + 16).toInt() and 0xFF
                val reason = buf.get(base + 17).toInt() and 0xFF
                buf.position(base + 20)
                buf.get(domScratch, 0, 140)
                val domLen = domScratch.indexOf(0.toByte()).let { if (it < 0) 140 else it }
                val dom = String(domScratch, 0, domLen, Charsets.US_ASCII)
                val (pkg, name) = resolveApp(uid)
                out.add(BreakageAlertItem(tsMs, uid, pkg, name, dom, kind, reason, metric))
            }
        }
        return out
    }

    fun actionLabel(action: Int): String = when (action) {
        ACTION_ALLOWED -> "ALLOWED"
        ACTION_BLOCKED_APP_WIFI -> "WI-FI BLOCK"
        ACTION_BLOCKED_APP_CELL -> "MOBILE BLOCK"
        ACTION_BLOCKED_APP_SCREEN_OFF -> "SCREEN-OFF"
        ACTION_BLOCKED_SLEEP_SHIELD -> "SLEEP SHIELD"
        ACTION_BLOCKED_DNS_DOMAIN -> "DNS BLOCK"
        ACTION_BLOCKED_SNI_DOMAIN -> "SNI BLOCK"
        ACTION_BLOCKED_QUIC -> "QUIC DROP"
        ACTION_BLOCKED_IPV6_LEAK -> "IPV6 GUARD"
        ACTION_BLOCKED_APP_DOMAIN -> "APP RULE"
        ACTION_BLOCKED_STRICT_DNS -> "STRICT DNS"
        ACTION_BLOCKED_DGA -> "DGA BLOCK"
        ACTION_BLOCKED_TIER3_STRICT -> "STRICT TIER3"
        else -> "BLOCKED"
    }

    fun reasonLabel(reasonCode: Int, beaconPeriodSec: Int = 0): String = when (reasonCode) {
        REASON_TIER0_CRITICAL_ALLOW -> "Critical Push (Tier 0)"
        REASON_FIRST_PARTY_SAFE -> "1st-Party Safe (Allowed)"
        REASON_TIER1_PURE_AD -> "Pure Ad / Malware (T1)"
        REASON_TIER2_THIRD_PARTY -> "3rd-Party Tracker (T2)"
        REASON_TIER3_STRICT -> "Strict Privacy (T3)"
        REASON_CNAME_CLOAK -> "CNAME Cloaked"
        REASON_SELF_HEALED -> "Self-Healed (Scoped Allow)"
        REASON_APP_POLICY -> "App Firewall Rule"
        REASON_USER_BLOCK -> "Custom Block"
        REASON_USER_ALLOW -> "Allowlisted"
        REASON_QUIC_DOWNGRADE -> "QUIC Downgrade"
        REASON_STRICT_DNS -> "Strict DNS Guard"
        REASON_DRAIN_SURVIVED -> "Active Transfer Kept"
        REASON_SLEEP_MEDIA_SAFE -> "Media Playback Safe"
        REASON_SLEEP_CALL_SAFE -> "Active Call Safe"
        REASON_SUSPECT_DGA -> "Suspect DGA Domain"
        REASON_STEALTH_BEACON -> if (beaconPeriodSec > 0) "Stealth Beacon (${beaconPeriodSec}s)" else "Stealth Beacon"
        REASON_HIGH_UPLOAD -> "High BG Upload"
        REASON_OBSERVE_ONLY -> "Observe Mode"
        else -> ""
    }

    fun categoryLabel(category: Int): String = when {
        (category and CAT_MALWARE) != 0 -> "Malware/Crypto"
        (category and CAT_SOCIAL) != 0 -> "Social Tracker"
        (category and CAT_ADS) != 0 -> "Ads"
        (category and CAT_TRACKERS) != 0 -> "Analytics"
        (category and CAT_OEM) != 0 -> "OEM Telemetry"
        (category and CAT_USER_BLOCK) != 0 -> "Custom Block"
        (category and CAT_USER_ALLOW) != 0 -> "Allowlisted"
        else -> ""
    }
}
