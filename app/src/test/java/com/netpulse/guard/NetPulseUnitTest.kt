package com.netpulse.guard

import com.netpulse.guard.data.HostsParser
import com.netpulse.guard.data.PrefsStore
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.monitor.UsageStatsHelper
import com.netpulse.guard.service.NetPulseVpnService
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class NetPulseUnitTest {
    @Test
    fun hostsParserHandlesAllFormats() {
        assertEquals("doubleclick.net", HostsParser.parseLine("0.0.0.0 doubleclick.net"))
        assertEquals("ads.yahoo.com", HostsParser.parseLine("127.0.0.1   ads.yahoo.com # inline comment"))
        assertEquals("telemetry.example.org", HostsParser.parseLine("||telemetry.example.org^\$third-party"))
        assertEquals("sub.tracker.io", HostsParser.parseLine("*.SUB.TRACKER.IO."))
        assertNull(HostsParser.parseLine("# comment"))
        assertNull(HostsParser.parseLine("! adblock header"))
        assertNull(HostsParser.parseLine("@@||safe.example.com^"))
        assertNull(HostsParser.parseLine("0.0.0.0 localhost"))
        assertNull(HostsParser.parseLine("0.0.0.0 127.0.0.1"))
    }

    @Test
    fun ipValidationWorks() {
        assertEquals("1.1.1.1", HostsParser.parseIpv4OrIpv6("1.1.1.1"))
        assertEquals("9.9.9.9", HostsParser.parseIpv4OrIpv6(" 9.9.9.9 "))
        assertEquals("2606:4700:4700::1111", HostsParser.parseIpv4OrIpv6("2606:4700:4700::1111"))
        assertNull(HostsParser.parseIpv4OrIpv6("999.1.1.1"))
        assertNull(HostsParser.parseIpv4OrIpv6("dns.google"))
    }

    @Test
    fun appRuleFlagsRoundTripWithObserveMode() {
        val original = AppRuleFlags(
            blockWifi = true,
            blockCellular = false,
            blockScreenOff = true,
            sleepExempt = true,
            bypassVpn = false,
            observeMode = true
        )
        val mask = original.toBitmask().toInt() and 0xFF
        val restored = AppRuleFlags.fromBitmask(mask)
        assertEquals(original, restored)
        assertTrue(restored.hasAnyBlock)
        assertTrue(restored.observeMode)
        assertFalse(AppRuleFlags().hasAnyBlock)
    }

    @Test
    fun ipv4MappedIpv6NormalizesForUidLookup() {
        // ::ffff:142.250.190.46
        val hi = 0L
        val lo = (0x0000FFFFL shl 32) or (142L shl 24) or (250L shl 16) or (190L shl 8) or 46L
        val bytes = NetPulseVpnService.normalizeSocketBytes(isIpv6 = true, hi = hi, lo = lo)
        assertArrayEquals(byteArrayOf(142.toByte(), 250.toByte(), 190.toByte(), 46.toByte()), bytes)
    }

    @Test
    fun behavioralGhostPingScoringDistinguishesOsPushFromTrackers() {
        assertTrue(UsageStatsHelper.isLikelyOsPushHost("mtalk.google.com"))
        assertFalse(UsageStatsHelper.isLikelyOsPushHost("graph.facebook.com"))
        val osPushScore = UsageStatsHelper.computeGhostScore(
            attempts = 10, blockedCount = 0, topCategory = 0, lastFgAgoMin = 120, isOsPush = true
        )
        val trackerScore = UsageStatsHelper.computeGhostScore(
            attempts = 10, blockedCount = 10, topCategory = NativeEngine.CAT_SOCIAL, lastFgAgoMin = 120, isOsPush = false
        )
        assertTrue("Expected tracker ($trackerScore) >> OS push ($osPushScore)", trackerScore >= 75 && osPushScore <= 30)
    }

    @Test
    fun nativeEventRecordByteLayoutMatchesCppStruct() {
        val buf = ByteBuffer.allocateDirect(NativeEngine.EVENT_RECORD_SIZE * 2)
            .order(ByteOrder.nativeOrder())

        buf.putLong(0, 1735300000123L)
        buf.putInt(8, 10245)
        buf.putInt(12, 1420)
        buf.putShort(16, 51234.toShort())
        buf.putShort(18, 443.toShort())
        buf.put(20, 6.toByte())
        buf.put(21, NativeEngine.ACTION_BLOCKED_STRICT_DNS.toByte())
        buf.put(22, NativeEngine.CAT_SOCIAL.toByte())
        buf.put(23, 0x61.toByte()) // SCREEN_OFF | CNAME_BLOCK | OBSERVE

        buf.position(24)
        buf.put("142.250.190.46\u0000".toByteArray(Charsets.US_ASCII))
        buf.position(64)
        buf.put("pixel.facebook.com\u0000".toByteArray(Charsets.US_ASCII))

        val events = NativeEngine.decodeEventBuffer(buf, 1) { uid ->
            if (uid == 10245) Pair("com.demo.app", "Demo App") else Pair("unknown", "Unknown")
        }
        assertEquals(1, events.size)
        val e = events[0]
        assertTrue(e.isBlocked)
        assertTrue(e.isScreenOff)
        assertTrue(e.isCnameBlock)
        assertTrue(e.isObserve)
        assertEquals("STRICT DNS", NativeEngine.actionLabel(e.action))
        assertEquals("Social Tracker", NativeEngine.categoryLabel(e.category))
    }

    @Test
    fun jsonEscapeEscapesSpecialChars() {
        assertEquals("a\\\"b\\\\c\\n", PrefsStore.jsonEsc("a\"b\\c\n"))
    }
}
