package com.netpulse.guard

import com.netpulse.guard.data.AppInfoRepository
import com.netpulse.guard.data.HostsParser
import com.netpulse.guard.data.PrefsStore
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.model.AppSmartProfile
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
    fun appRuleFlagsAndSmartProfilesRoundTrip() {
        val original = AppRuleFlags(
            blockWifi = true,
            blockCellular = false,
            blockScreenOff = true,
            sleepExempt = true,
            bypassVpn = false,
            observeMode = true,
            strictProfile = true,
            offlineJail = false
        )
        val mask = original.toBitmask().toInt() and 0xFF
        val restored = AppRuleFlags.fromBitmask(mask)
        assertEquals(original, restored)
        assertEquals(AppSmartProfile.STRICT_PRIVACY, restored.smartProfile)

        val trans = AppRuleFlags().withProfile(AppSmartProfile.TRANSPARENT)
        assertTrue(trans.bypassVpn)
        assertFalse(trans.offlineJail)
        assertEquals(AppSmartProfile.TRANSPARENT, trans.smartProfile)

        val jail = AppRuleFlags().withProfile(AppSmartProfile.OFFLINE_JAIL)
        assertTrue(jail.offlineJail && jail.blockWifi && jail.blockCellular && jail.blockScreenOff)
        assertEquals(AppSmartProfile.OFFLINE_JAIL, jail.smartProfile)
    }

    @Test
    fun criticalBankingClassifierDetectsFinancialAndAuthApps() {
        assertTrue(AppInfoRepository.isCriticalPackageHeuristic("com.snapwork.hdfc", "HDFC Bank"))
        assertTrue(AppInfoRepository.isCriticalPackageHeuristic("in.org.npci.upiapp", "BHIM"))
        assertTrue(AppInfoRepository.isCriticalPackageHeuristic("com.duosecurity.duomobile", "Duo Mobile"))
        assertTrue(AppInfoRepository.isCriticalPackageHeuristic("com.digilocker.android", "DigiLocker"))
        assertFalse(AppInfoRepository.isCriticalPackageHeuristic("com.random.puzzle.game", "Block Puzzle"))
    }

    @Test
    fun ipv4MappedIpv6NormalizesForUidLookup() {
        val hi = 0L
        val lo = (0x0000FFFFL shl 32) or (142L shl 24) or (250L shl 16) or (190L shl 8) or 46L
        val bytes = NetPulseVpnService.normalizeSocketBytes(isIpv6 = true, hi = hi, lo = lo)
        assertArrayEquals(byteArrayOf(142.toByte(), 250.toByte(), 190.toByte(), 46.toByte()), bytes)
    }

    @Test
    fun behavioralGhostPingScoringWithBeaconBoost() {
        assertTrue(UsageStatsHelper.isLikelyOsPushHost("mtalk.google.com"))
        assertFalse(UsageStatsHelper.isLikelyOsPushHost("graph.facebook.com"))
        val osPushScore = UsageStatsHelper.computeGhostScore(
            attempts = 10, blockedCount = 0, topCategory = 0, lastFgAgoMin = 120, isOsPush = true, beaconPeriodSec = 0
        )
        val beaconScore = UsageStatsHelper.computeGhostScore(
            attempts = 6, blockedCount = 0, topCategory = 0, lastFgAgoMin = 90, isOsPush = false, beaconPeriodSec = 60
        )
        assertTrue("Expected beacon ($beaconScore) >> OS push ($osPushScore)", beaconScore >= 70 && osPushScore <= 30)
    }

    @Test
    fun nativeEventRecord208AndAlert160MatchCppStructs() {
        assertEquals(208, NativeEngine.EVENT_RECORD_SIZE)
        assertEquals(160, NativeEngine.ALERT_RECORD_SIZE)

        val buf = ByteBuffer.allocateDirect(NativeEngine.EVENT_RECORD_SIZE)
            .order(ByteOrder.nativeOrder())

        buf.putLong(0, 1735300000123L)
        buf.putInt(8, 10245)
        buf.putInt(12, 1420)
        buf.putShort(16, 51234.toShort())
        buf.putShort(18, 443.toShort())
        buf.put(20, 6.toByte())
        buf.put(21, NativeEngine.ACTION_BLOCKED_TIER3_STRICT.toByte())
        buf.put(22, NativeEngine.CAT_SOCIAL.toByte())
        buf.put(23, 0x61.toByte()) // SCREEN_OFF | CNAME_BLOCK | OBSERVE

        buf.position(24)
        buf.put("142.250.190.46\u0000".toByteArray(Charsets.US_ASCII))
        buf.position(64)
        buf.put("app.link\u0000".toByteArray(Charsets.US_ASCII))

        buf.put(192, NativeEngine.REASON_TIER3_STRICT.toByte())
        buf.put(193, 0x03.toByte()) // SUSPECT_DGA | STEALTH_BEACON
        buf.put(194, 84.toByte())
        buf.put(195, 3.toByte())
        buf.putShort(196, 1.toShort())
        buf.putShort(198, 2.toShort())
        buf.putShort(200, 0.toShort())
        buf.putShort(202, 60.toShort())

        val events = NativeEngine.decodeEventBuffer(buf, 1) { uid ->
            if (uid == 10245) Pair("com.demo.app", "Demo App") else Pair("unknown", "Unknown")
        }
        assertEquals(1, events.size)
        val e = events[0]
        assertTrue(e.isBlocked && e.isScreenOff && e.isCnameBlock && e.isSuspectDga && e.isStealthBeacon)
        assertEquals(84, e.dgaScore)
        assertEquals(3, e.tier)
        assertEquals(60, e.beaconPeriodSec)
        assertEquals("STRICT TIER3", NativeEngine.actionLabel(e.action))
        assertEquals("Strict Privacy (T3)", NativeEngine.reasonLabel(e.reasonCode))

        val abuf = ByteBuffer.allocateDirect(NativeEngine.ALERT_RECORD_SIZE).order(ByteOrder.nativeOrder())
        abuf.putLong(0, 1735300009999L)
        abuf.putInt(8, 10245)
        abuf.putInt(12, 5)
        abuf.put(16, NativeEngine.ALERT_RETRY_STORM.toByte())
        abuf.put(17, NativeEngine.REASON_TIER2_THIRD_PARTY.toByte())
        abuf.position(20)
        abuf.put("api.stuck.com\u0000".toByteArray(Charsets.US_ASCII))
        val alerts = NativeEngine.decodeAlertBuffer(abuf, 1) { Pair("com.demo.app", "Demo App") }
        assertEquals(1, alerts.size)
        assertEquals("api.stuck.com", alerts[0].domain)
        assertEquals(5L, alerts[0].metric)
        assertEquals(NativeEngine.ALERT_RETRY_STORM, alerts[0].kind)
    }

    @Test
    fun jsonEscapeEscapesSpecialChars() {
        assertEquals("a\\\"b\\\\c\\n", PrefsStore.jsonEsc("a\"b\\c\n"))
    }
}
