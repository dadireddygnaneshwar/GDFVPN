package com.netpulse.guard.engine

import com.netpulse.guard.model.RadarEvent
import com.netpulse.guard.service.NetPulseVpnService
import java.nio.ByteBuffer
import java.nio.ByteOrder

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

    const val EVENT_RECORD_SIZE = 192

    private var loaded = false
    private val ipScratch = ByteArray(40)
    private val domScratch = ByteArray(128)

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

    external fun nativeStart(tunFd: Int, mode: Int, selfUid: Int, vpnService: NetPulseVpnService): Boolean
    external fun nativeStop()
    external fun nativeIsRunning(): Boolean
    external fun nativeSetNetworkState(networkType: Int, upstreamDnsV4: String, upstreamDnsV6: String)
    external fun nativeSetScreenState(isScreenOff: Boolean, sleepShieldActive: Boolean)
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
    external fun nativeAddAppDomainRule(uid: Int, domain: String, isAllow: Boolean)
    external fun nativeSetStagingAppRules(uids: IntArray, flags: ByteArray)
    external fun nativeCommitRules(): Int
    external fun nativeUpdateAppRulesLive(uids: IntArray, flags: ByteArray)
    external fun nativeDrainEventsInto(directBuffer: ByteBuffer): Int
    external fun nativeGetStats(outStats: LongArray)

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
                        bytes = bytes
                    )
                )
            }
        }
        return result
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
        else -> "BLOCKED"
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
