package com.netpulse.guard

import com.netpulse.guard.data.HostsParser
import com.netpulse.guard.data.PrefsStore
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppRuleFlags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
        assertNull(HostsParser.parseLine("invalid domain with spaces"))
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
    fun appRuleFlagsRoundTrip() {
        val original = AppRuleFlags(
            blockWifi = true,
            blockCellular = false,
            blockScreenOff = true,
            sleepExempt = true,
            bypassVpn = false
        )
        val mask = original.toBitmask().toInt() and 0xFF
        val restored = AppRuleFlags.fromBitmask(mask)
        assertEquals(original, restored)
        assertTrue(restored.hasAnyBlock)
        assertFalse(AppRuleFlags().hasAnyBlock)
    }

    @Test
    fun nativeEventRecordByteLayoutMatchesCppStruct() {
        val buf = ByteBuffer.allocateDirect(NativeEngine.EVENT_RECORD_SIZE * 2)
            .order(ByteOrder.nativeOrder())

        // Write record 0 matching C++ EventRecord POD (192 bytes)
        buf.putLong(0, 1735300000123L) // timestampMs
        buf.putInt(8, 10245)            // uid
        buf.putInt(12, 1420)            // bytes
        buf.putShort(16, 51234.toShort()) // srcPort
        buf.putShort(18, 443.toShort())   // dstPort
        buf.put(20, 6.toByte())           // PROTO_TCP
        buf.put(21, NativeEngine.ACTION_BLOCKED_SNI_DOMAIN.toByte())
        buf.put(22, NativeEngine.CAT_TRACKERS.toByte())
        buf.put(23, 0x11.toByte())        // SCREEN_OFF | SNI_MATCH

        val ip = "142.250.190.46\u0000".toByteArray(Charsets.US_ASCII)
        buf.position(24)
        buf.put(ip)

        val dom = "app-measurement.com\u0000".toByteArray(Charsets.US_ASCII)
        buf.position(64)
        buf.put(dom)

        val events = NativeEngine.decodeEventBuffer(buf, 1) { uid ->
            if (uid == 10245) Pair("com.demo.app", "Demo App") else Pair("unknown", "Unknown")
        }
        assertEquals(1, events.size)
        val e = events[0]
        assertEquals(1735300000123L, e.timestampMs)
        assertEquals(10245, e.uid)
        assertEquals(1420L, e.bytes)
        assertEquals(51234, e.srcPort)
        assertEquals(443, e.dstPort)
        assertEquals("TCP", e.protocolLabel)
        assertTrue(e.isBlocked)
        assertTrue(e.isScreenOff)
        assertTrue(e.isSni)
        assertEquals("142.250.190.46", e.dstIp)
        assertEquals("app-measurement.com", e.domain)
        assertEquals("Demo App", e.appName)
        assertEquals("Tracker", NativeEngine.categoryLabel(e.category))
    }

    @Test
    fun jsonEscapeEscapesSpecialChars() {
        val escaped = PrefsStore.jsonEsc("a\"b\\c\n")
        assertNotNull(escaped)
        assertEquals("a\\\"b\\\\c\\n", escaped)
    }
}
