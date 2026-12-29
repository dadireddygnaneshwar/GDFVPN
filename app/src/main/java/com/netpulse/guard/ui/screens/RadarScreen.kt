package com.netpulse.guard.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netpulse.guard.data.AppInfoRepository
import com.netpulse.guard.data.RadarDatabase
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.AppDomainStats
import com.netpulse.guard.model.BreakGlassEntry
import com.netpulse.guard.model.BreakageAlertItem
import com.netpulse.guard.model.EngineStatsSnapshot
import com.netpulse.guard.model.FalsePositiveSuggestion
import com.netpulse.guard.model.FirewallMode
import com.netpulse.guard.model.GhostPingSummary
import com.netpulse.guard.model.NetworkSnapshot
import com.netpulse.guard.model.RadarEvent
import com.netpulse.guard.model.RadarFilter
import com.netpulse.guard.model.SparklineBucket
import com.netpulse.guard.ui.components.ActivitySparklineCard
import com.netpulse.guard.ui.components.StatTile
import com.netpulse.guard.ui.components.StatusPill
import com.netpulse.guard.ui.components.formatBytes
import com.netpulse.guard.ui.components.formatCompactCount
import com.netpulse.guard.ui.theme.BlockedCrimson
import com.netpulse.guard.ui.theme.MonoTabular
import com.netpulse.guard.ui.theme.NetPulseIcons
import com.netpulse.guard.ui.theme.OledBlack
import com.netpulse.guard.ui.theme.PanelElevated
import com.netpulse.guard.ui.theme.PanelSlate
import com.netpulse.guard.ui.theme.PanelStroke
import com.netpulse.guard.ui.theme.RadarCyan
import com.netpulse.guard.ui.theme.ShieldEmerald
import com.netpulse.guard.ui.theme.TextMuted
import com.netpulse.guard.ui.theme.TextPrimary
import com.netpulse.guard.ui.theme.TextSecondary
import com.netpulse.guard.ui.theme.WarningAmber
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RadarScreen(
    stats: EngineStatsSnapshot,
    mode: FirewallMode,
    network: NetworkSnapshot,
    blockedToday: Long,
    ghostPingsToday: Long,
    activeRuleCount: Int,
    sparkline: List<SparklineBucket>,
    events: List<RadarEvent>,
    ghostRanking: List<GhostPingSummary>,
    breakGlassEntries: List<BreakGlassEntry>,
    activeAlerts: List<BreakageAlertItem>,
    breakagesToday: Int,
    activeForegroundUid: Int,
    falsePositiveSuggestions: List<FalsePositiveSuggestion>,
    openRepairSignal: Boolean,
    onConsumeRepairSignal: () -> Unit,
    radarDb: RadarDatabase,
    appInfos: AppInfoRepository,
    activeFilter: RadarFilter,
    onSelectFilter: (RadarFilter) -> Unit,
    onToggleFirewall: () -> Unit,
    onClearLogs: () -> Unit,
    onExportCsv: () -> Unit,
    onBlockDomainGlobal: (String) -> Unit,
    onAllowDomainGlobal: (String) -> Unit,
    onBlockDomainForApp: (Int, String) -> Unit,
    onAllowDomainForApp: (Int, String, Boolean) -> Unit,
    onAllowBreakGlass: (Int, String, String, Long) -> Unit,
    onRemoveBreakGlass: (BreakGlassEntry) -> Unit,
    onPromoteFalsePositive: (String) -> Unit,
    onDismissFalsePositive: (String) -> Unit,
    onDismissAlert: (Int, String) -> Unit,
    onCutAppBackground: (Int) -> Unit,
    onInspectApp: (Int) -> Unit
) {
    val context = LocalContext.current
    var showGhostRanking by remember { mutableStateOf(false) }
    var selectedEvent by remember { mutableStateOf<RadarEvent?>(null) }
    var showRepairSheet by remember { mutableStateOf(false) }
    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    LaunchedEffect(openRepairSignal) {
        if (openRepairSignal) {
            showRepairSheet = true
            onConsumeRepairSignal()
        }
    }

    val totalFlows = stats.allowedFlows + stats.blockedFlows
    val safeAccuracy = if (totalFlows + breakagesToday == 0L) 100.0
        else (totalFlows.toDouble() / (totalFlows + breakagesToday).toDouble()) * 100.0

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(OledBlack),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Header + Master Firewall Power Toggle Pill
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "NetPulse Guard",
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextPrimary,
                        letterSpacing = (-0.4).sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        StatusPill(
                            text = if (stats.isRunning) mode.label else "Standby",
                            dotColor = if (stats.isRunning) ShieldEmerald else TextMuted
                        )
                        StatusPill(
                            text = network.label,
                            dotColor = when (network.kind.code) {
                                1 -> RadarCyan
                                2 -> WarningAmber
                                else -> TextMuted
                            }
                        )
                    }
                }

                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(
                            if (stats.isRunning) ShieldEmerald.copy(alpha = 0.16f) else PanelSlate
                        )
                        .border(
                            width = 1.2.dp,
                            color = if (stats.isRunning) ShieldEmerald else PanelStroke,
                            shape = RoundedCornerShape(999.dp)
                        )
                        .clickable { onToggleFirewall() }
                        .padding(horizontal = 14.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = NetPulseIcons.Power,
                        contentDescription = "Toggle Firewall",
                        tint = if (stats.isRunning) ShieldEmerald else TextSecondary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (stats.isRunning) "ON" else "OFF",
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (stats.isRunning) ShieldEmerald else TextSecondary
                    )
                }
            }
        }

        // Health & Breakage Banner + "Repair Current App"
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (breakagesToday > 0) WarningAmber.copy(alpha = 0.12f) else ShieldEmerald.copy(alpha = 0.08f))
                    .border(
                        1.dp,
                        if (breakagesToday > 0) WarningAmber.copy(alpha = 0.5f) else ShieldEmerald.copy(alpha = 0.3f),
                        RoundedCornerShape(12.dp)
                    )
                    .padding(horizontal = 11.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                    Text(
                        text = "$breakagesToday suspected app breakages today · ${"%.1f".format(Locale.US, safeAccuracy)}% safe",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (breakagesToday > 0) WarningAmber else ShieldEmerald,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "1st-Party Safe: ${stats.firstPartyAllowed} · Tier 0 Push/Auth: ${stats.tier0Allowed}",
                        style = MonoTabular.copy(fontSize = 9.5.sp, color = TextSecondary),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Text(
                    text = "Repair App",
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Bold,
                    color = OledBlack,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(if (breakagesToday > 0) WarningAmber else RadarCyan)
                        .clickable { showRepairSheet = true }
                        .padding(horizontal = 9.dp, vertical = 5.dp)
                )
            }
        }

        // Active Self-Healing / Anomaly Alert Cards
        if (activeAlerts.isNotEmpty()) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    for (alert in activeAlerts.take(3)) {
                        val isUpload = alert.kind == NativeEngine.ALERT_HIGH_UPLOAD_ANOMALY
                        val isBeacon = alert.kind == NativeEngine.ALERT_STEALTH_BEACON
                        val color = if (isUpload || isBeacon) BlockedCrimson else WarningAmber
                        val title = when (alert.kind) {
                            NativeEngine.ALERT_RETRY_STORM -> "Is ${alert.appName} stuck? (${alert.metric} retries)"
                            NativeEngine.ALERT_ZERO_PAYLOAD_STALL -> "Possible stall in ${alert.appName}"
                            NativeEngine.ALERT_HIGH_UPLOAD_ANOMALY -> "High BG Upload: ${alert.appName} (${alert.metric} KB)"
                            else -> "Stealth Beacon: ${alert.appName} (${alert.metric}s)"
                        }
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(color.copy(alpha = 0.12f))
                                .border(1.dp, color.copy(alpha = 0.5f), RoundedCornerShape(12.dp))
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(title, fontSize = 12.sp, fontWeight = FontWeight.Bold, color = color, modifier = Modifier.weight(1f))
                                Icon(
                                    NetPulseIcons.Close,
                                    contentDescription = "Dismiss",
                                    tint = TextSecondary,
                                    modifier = Modifier.size(15.dp).clickable { onDismissAlert(alert.uid, alert.domain) }
                                )
                            }
                            Text(alert.domain, style = MonoTabular.copy(fontSize = 11.sp, color = TextPrimary))
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if (isUpload || isBeacon) {
                                    Text(
                                        "Block Background Now",
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = OledBlack,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(6.dp))
                                            .background(BlockedCrimson)
                                            .clickable {
                                                onCutAppBackground(alert.uid)
                                                onDismissAlert(alert.uid, alert.domain)
                                            }
                                            .padding(horizontal = 9.dp, vertical = 4.dp)
                                    )
                                } else {
                                    Text(
                                        "Allow 10m (Test Fix)",
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = OledBlack,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(6.dp))
                                            .background(ShieldEmerald)
                                            .clickable {
                                                onAllowBreakGlass(alert.uid, alert.domain, alert.domain, 10 * 60_000L)
                                                onDismissAlert(alert.uid, alert.domain)
                                            }
                                            .padding(horizontal = 9.dp, vertical = 4.dp)
                                    )
                                    Text(
                                        "Fix Permanently",
                                        fontSize = 10.5.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = RadarCyan,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(6.dp))
                                            .background(PanelSlate)
                                            .border(1.dp, RadarCyan.copy(alpha = 0.5f), RoundedCornerShape(6.dp))
                                            .clickable {
                                                onAllowDomainForApp(alert.uid, alert.domain, true)
                                                onDismissAlert(alert.uid, alert.domain)
                                            }
                                            .padding(horizontal = 9.dp, vertical = 4.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // False-Positive Promotion Suggestion Banner (>= 3 unrelated apps unblocked)
        if (falsePositiveSuggestions.isNotEmpty()) {
            val sug = falsePositiveSuggestions.first()
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(RadarCyan.copy(alpha = 0.12f))
                        .border(1.dp, RadarCyan.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                        .padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            "Unblocked ${sug.domain} for ${sug.appCount} apps",
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Bold,
                            color = RadarCyan
                        )
                        Text("Promote to Global Allowlist?", fontSize = 10.5.sp, color = TextSecondary)
                    }
                    Text(
                        "Promote",
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = OledBlack,
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(ShieldEmerald)
                            .clickable { onPromoteFalsePositive(sug.domain) }
                            .padding(horizontal = 8.dp, vertical = 5.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Icon(
                        NetPulseIcons.Close,
                        contentDescription = "Dismiss",
                        tint = TextSecondary,
                        modifier = Modifier.size(16.dp).clickable { onDismissFalsePositive(sug.domain) }
                    )
                }
            }
        }

        // Private DNS Conflict Warning Pill
        if (network.isPrivateDnsActive && !network.privateDnsServerName.isNullOrBlank()) {
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(WarningAmber.copy(alpha = 0.12f))
                        .border(1.dp, WarningAmber.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                        .clickable {
                            runCatching { context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
                        }
                        .padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(NetPulseIcons.Warning, contentDescription = null, tint = WarningAmber, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Private DNS active (${network.privateDnsServerName})",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = WarningAmber,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text("May bypass local DNS filtering. Tap to adjust settings.", fontSize = 10.5.sp, color = TextSecondary)
                    }
                }
            }
        }

        // Live Canvas Sparkline
        item { ActivitySparklineCard(buckets = sparkline, isRunning = stats.isRunning) }

        // Active Break-Glass Timers Banner
        if (breakGlassEntries.isNotEmpty()) {
            item {
                val now = System.currentTimeMillis()
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    for (bg in breakGlassEntries) {
                        val remMin = ((bg.expiresAtMs - now + 59_999L) / 60_000L).coerceAtLeast(1L)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(ShieldEmerald.copy(alpha = 0.12f))
                                .border(1.dp, ShieldEmerald.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                                .padding(horizontal = 11.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Break-Glass · ${bg.label} (${remMin}m left)",
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = ShieldEmerald,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Icon(
                                NetPulseIcons.Close,
                                contentDescription = "Revoke",
                                tint = TextSecondary,
                                modifier = Modifier.size(16.dp).clickable { onRemoveBreakGlass(bg) }
                            )
                        }
                    }
                }
            }
        }

        // 3 Stat Tiles
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatTile("Blocked Today", formatCompactCount(blockedToday), BlockedCrimson, Modifier.weight(1f))
                StatTile("Ghost Pings", formatCompactCount(ghostPingsToday), WarningAmber, Modifier.weight(1f))
                StatTile("Active Rules", formatCompactCount(activeRuleCount.toLong()), ShieldEmerald, Modifier.weight(1f))
            }
        }

        // Feed Switcher + Export / Clear
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(PanelSlate)
                        .border(1.dp, PanelStroke, RoundedCornerShape(10.dp))
                        .padding(3.dp),
                    horizontalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    SegmentTab("Live Feed", !showGhostRanking) { showGhostRanking = false }
                    SegmentTab("Ghost Ranking", showGhostRanking) { showGhostRanking = true }
                }

                Row {
                    IconButton(onClick = onExportCsv, modifier = Modifier.size(34.dp)) {
                        Icon(NetPulseIcons.Download, contentDescription = "Export CSV", tint = RadarCyan, modifier = Modifier.size(18.dp))
                    }
                    IconButton(onClick = onClearLogs, modifier = Modifier.size(34.dp)) {
                        Icon(NetPulseIcons.Trash, contentDescription = "Clear Logs", tint = TextSecondary, modifier = Modifier.size(17.dp))
                    }
                }
            }
        }

        if (!showGhostRanking) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    for (f in RadarFilter.entries) {
                        val selected = f == activeFilter
                        Text(
                            text = f.label,
                            fontSize = 11.5.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            color = if (selected) OledBlack else TextSecondary,
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .background(if (selected) RadarCyan else PanelSlate)
                                .border(1.dp, if (selected) RadarCyan else PanelStroke, RoundedCornerShape(999.dp))
                                .clickable { onSelectFilter(f) }
                                .padding(horizontal = 12.dp, vertical = 6.dp)
                        )
                    }
                }
            }

            if (events.isEmpty()) {
                item {
                    EmptyRadarCard(
                        title = if (stats.isRunning) "Monitoring quietly..." else "Firewall is paused",
                        subtitle = if (stats.isRunning) {
                            "New DNS queries, TLS SNI checks, ASN labels, and context-aware decisions stream here."
                        } else {
                            "Tap ON to start the local mmap-backed TUN engine. Zero traffic leaves through any VPN server."
                        }
                    )
                }
            } else {
                items(events, key = { it.id }) { evt ->
                    EventRowCard(evt = evt, timeFmt = timeFmt) { selectedEvent = evt }
                }
            }
        } else {
            if (ghostRanking.isEmpty()) {
                item {
                    EmptyRadarCard(
                        title = "No screen-off pings yet",
                        subtitle = "Lock your screen with the firewall running to detect metronomic stealth beacons and background wakeups."
                    )
                }
            } else {
                items(ghostRanking, key = { "${it.uid}:${it.domain}" }) { gp ->
                    GhostPingRow(gp) { onInspectApp(gp.uid) }
                }
            }
        }
    }

    // "Repair Current App" Quick-Fix Sheet
    if (showRepairSheet) {
        val targetUid = if (activeForegroundUid >= 10000) activeForegroundUid else (events.firstOrNull { it.isBlocked && it.uid >= 10000 }?.uid ?: -1)
        val targetName = if (targetUid >= 0) appInfos.resolveUid(targetUid).second else "Current App"
        var recentBlocked by remember(targetUid) { mutableStateOf<List<AppDomainStats>>(emptyList()) }
        LaunchedEffect(targetUid) {
            if (targetUid >= 10000) {
                recentBlocked = withContext(Dispatchers.IO) { radarDb.queryLastBlockedForUid(targetUid, 5) }
            }
        }

        ModalBottomSheet(
            onDismissRequest = { showRepairSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = PanelSlate,
            contentColor = TextPrimary
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text("Repair Current App · $targetName", fontSize = 16.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                Text(
                    "Last 5 blocked domains sorted by breakage likelihood. Unblocking creates a scoped per-app fix only.",
                    fontSize = 11.5.sp, color = TextSecondary
                )
                if (recentBlocked.isEmpty()) {
                    Text("No recent blocked domains recorded for $targetName.", fontSize = 12.sp, color = ShieldEmerald)
                } else {
                    for (dom in recentBlocked) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(PanelElevated)
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(dom.domain, style = MonoTabular.copy(fontSize = 11.5.sp, color = RadarCyan), maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("${dom.attempts} blocked attempts", fontSize = 10.sp, color = TextMuted)
                            }
                            Text(
                                "Unblock",
                                fontSize = 10.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = OledBlack,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(ShieldEmerald)
                                    .clickable {
                                        onAllowDomainForApp(targetUid, dom.domain, true)
                                        showRepairSheet = false
                                    }
                                    .padding(horizontal = 9.dp, vertical = 5.dp)
                            )
                        }
                    }
                }
                if (targetUid >= 10000) {
                    Button(
                        onClick = {
                            onAllowBreakGlass(targetUid, "", targetName, 15 * 60_000L)
                            showRepairSheet = false
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = WarningAmber.copy(alpha = 0.2f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Temporarily Exempt App (15 min)", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = WarningAmber)
                    }
                }
                Spacer(Modifier.height(14.dp))
            }
        }
    }

    // Event Quick-Action Bottom Sheet
    selectedEvent?.let { evt ->
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val reasonText = NativeEngine.reasonLabel(evt.reasonCode, evt.beaconPeriodSec)
        ModalBottomSheet(
            onDismissRequest = { selectedEvent = null },
            sheetState = sheetState,
            containerColor = PanelSlate,
            contentColor = TextPrimary
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(evt.appName, fontSize = 17.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                    ActionBadge(evt.action)
                }
                Text(evt.displayHost, style = MonoTabular.copy(fontSize = 13.5.sp, color = RadarCyan))
                if (reasonText.isNotEmpty() || evt.asnLabel.isNotEmpty()) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (reasonText.isNotEmpty()) {
                            MiniChip(reasonText, if (evt.isBlocked) BlockedCrimson else ShieldEmerald)
                        }
                        if (evt.dgaScore >= 60) {
                            MiniChip("DGA ${evt.dgaScore}/100", WarningAmber)
                        }
                    }
                }
                Text(
                    text = "${evt.protocolLabel} · ${evt.dstIp}:${evt.dstPort} · ${formatBytes(evt.bytes)}" +
                        (if (evt.asnLabel.isNotEmpty()) "\n${evt.asnLabel}" else "") +
                        (if (evt.isScreenOff) " · Screen-Off" else ""),
                    style = MonoTabular.copy(fontSize = 11.sp, color = TextSecondary)
                )

                if (evt.domain.isNotBlank()) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onBlockDomainGlobal(evt.domain); selectedEvent = null },
                            colors = ButtonDefaults.buttonColors(containerColor = BlockedCrimson),
                            modifier = Modifier.weight(1f)
                        ) { Text("Block Globally", fontSize = 12.sp, color = Color.White) }
                        OutlinedButton(
                            onClick = { onAllowDomainGlobal(evt.domain); selectedEvent = null },
                            modifier = Modifier.weight(1f)
                        ) { Text("Allow Globally", fontSize = 12.sp, color = ShieldEmerald) }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { onBlockDomainForApp(evt.uid, evt.domain); selectedEvent = null },
                            modifier = Modifier.weight(1f)
                        ) { Text("Block for App", fontSize = 12.sp, color = WarningAmber) }
                        OutlinedButton(
                            onClick = { onAllowDomainForApp(evt.uid, evt.domain, evt.isBlocked); selectedEvent = null },
                            modifier = Modifier.weight(1f)
                        ) { Text("Allow for App", fontSize = 12.sp, color = RadarCyan) }
                    }
                }

                if (evt.uid >= 0 || evt.domain.isNotBlank()) {
                    Button(
                        onClick = {
                            if (evt.domain.isNotBlank()) {
                                onAllowBreakGlass(evt.uid, evt.domain, evt.domain, 10 * 60_000L)
                            } else {
                                onAllowBreakGlass(evt.uid, "", evt.appName, 10 * 60_000L)
                            }
                            selectedEvent = null
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = ShieldEmerald.copy(alpha = 0.2f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            if (evt.domain.isNotBlank()) "Allow ${evt.domain} for 10 min" else "Allow ${evt.appName} for 10 min",
                            fontSize = 12.sp, fontWeight = FontWeight.Bold, color = ShieldEmerald,
                            maxLines = 1, overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                if (evt.uid >= 0) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { onCutAppBackground(evt.uid); selectedEvent = null },
                            modifier = Modifier.weight(1f)
                        ) { Text("Cut Background", fontSize = 12.sp, color = WarningAmber) }
                        OutlinedButton(
                            onClick = { val uid = evt.uid; selectedEvent = null; onInspectApp(uid) },
                            modifier = Modifier.weight(1f)
                        ) { Text("Inspect App", fontSize = 12.sp, color = TextPrimary) }
                    }
                }
                Spacer(Modifier.height(14.dp))
            }
        }
    }
}

@Composable
private fun SegmentTab(label: String, selected: Boolean, onClick: () -> Unit) {
    Text(
        text = label,
        fontSize = 11.5.sp,
        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
        color = if (selected) OledBlack else TextSecondary,
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(if (selected) ShieldEmerald else Color.Transparent)
            .clickable { onClick() }
            .padding(horizontal = 11.dp, vertical = 5.dp)
    )
}

@Composable
private fun EventRowCard(evt: RadarEvent, timeFmt: SimpleDateFormat, onClick: () -> Unit) {
    val accent = when {
        evt.isBlocked -> BlockedCrimson
        evt.isSuspectDga || evt.isStealthBeacon -> WarningAmber
        evt.isSelfHealed -> ShieldEmerald
        evt.isObserve -> RadarCyan
        evt.isScreenOff -> WarningAmber
        else -> RadarCyan
    }
    val reasonLabel = NativeEngine.reasonLabel(evt.reasonCode, evt.beaconPeriodSec)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(PanelSlate)
            .border(1.dp, if (evt.isBlocked) BlockedCrimson.copy(alpha = 0.35f) else PanelStroke, RoundedCornerShape(12.dp))
            .clickable { onClick() }
            .padding(horizontal = 12.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(modifier = Modifier.width(3.dp).height(42.dp).clip(RoundedCornerShape(2.dp)).background(accent))
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = evt.appName,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                if (evt.isScreenOff) MiniChip("LOCKED", WarningAmber)
                if (evt.isStealthBeacon) MiniChip("BEACON ${evt.beaconPeriodSec}s", BlockedCrimson)
                else if (evt.isSuspectDga) MiniChip("DGA ${evt.dgaScore}", WarningAmber)
                else if (evt.isCnameBlock) MiniChip("CNAME", BlockedCrimson)
                else if (evt.isSni) MiniChip("SNI", RadarCyan)
                if (evt.isObserve) MiniChip("OBS", ShieldEmerald)
            }
            Spacer(Modifier.height(1.dp))
            Text(
                text = evt.displayHost,
                style = MonoTabular.copy(fontSize = 11.5.sp, color = TextSecondary),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (reasonLabel.isNotEmpty() || evt.asnLabel.isNotEmpty()) {
                Spacer(Modifier.height(2.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (reasonLabel.isNotEmpty()) {
                        MiniChip(reasonLabel, if (evt.isBlocked) BlockedCrimson else if (evt.isFirstParty || evt.isSelfHealed) ShieldEmerald else RadarCyan)
                    }
                    if (evt.asnLabel.isNotEmpty()) {
                        Text(
                            text = evt.asnLabel,
                            fontSize = 9.5.sp,
                            color = TextMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
            Spacer(Modifier.height(1.dp))
            Text(
                text = "${timeFmt.format(Date(evt.timestampMs))} · ${evt.protocolLabel}:${evt.dstPort} · ${formatBytes(evt.bytes)}",
                style = MonoTabular.copy(fontSize = 9.5.sp, color = TextMuted),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(8.dp))
        ActionBadge(evt.action)
    }
}

@Composable
private fun MiniChip(text: String, color: Color) {
    Text(
        text = text,
        fontSize = 8.sp,
        fontWeight = FontWeight.Bold,
        color = color,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier
            .clip(RoundedCornerShape(4.dp))
            .background(color.copy(alpha = 0.16f))
            .padding(horizontal = 4.dp, vertical = 1.dp)
    )
}

@Composable
private fun ActionBadge(action: Int) {
    val isBlocked = action != 0
    val color = if (isBlocked) BlockedCrimson else ShieldEmerald
    Text(
        text = NativeEngine.actionLabel(action),
        fontSize = 9.sp,
        fontWeight = FontWeight.Bold,
        color = color,
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.15f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(6.dp))
            .padding(horizontal = 7.dp, vertical = 3.dp)
    )
}

@Composable
private fun GhostPingRow(gp: GhostPingSummary, onClick: () -> Unit) {
    val scoreColor = when {
        gp.isLikelyOsPush -> ShieldEmerald
        gp.beaconPeriodSec > 0 || gp.ghostScore >= 65 -> BlockedCrimson
        gp.ghostScore >= 35 -> WarningAmber
        else -> RadarCyan
    }
    val catLabel = NativeEngine.categoryLabel(gp.topCategory)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(PanelSlate)
            .border(1.dp, scoreColor.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
            .clickable { onClick() }
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier.size(34.dp).clip(CircleShape).background(scoreColor.copy(alpha = 0.14f)),
            contentAlignment = Alignment.Center
        ) {
            Text("${gp.ghostScore}", style = MonoTabular.copy(fontSize = 12.sp, fontWeight = FontWeight.Bold, color = scoreColor))
        }
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(
                    gp.appName, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary,
                    maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false)
                )
                if (gp.beaconPeriodSec > 0) MiniChip("BEACON ${gp.beaconPeriodSec}s", BlockedCrimson)
                else if (gp.isLikelyOsPush) MiniChip("OS PUSH", ShieldEmerald)
                else if (catLabel.isNotEmpty()) MiniChip(catLabel.uppercase(), BlockedCrimson)
            }
            Text(gp.domain, style = MonoTabular.copy(fontSize = 11.5.sp, color = RadarCyan), maxLines = 1, overflow = TextOverflow.Ellipsis)
            val fgText = gp.lastFgAgoMin?.let { " · idle ${it}m" } ?: ""
            val beaconText = if (gp.beaconPeriodSec > 0) " · every ${gp.beaconPeriodSec}s" else ""
            Text("${gp.blockedCount} blocked · ${formatBytes(gp.totalBytes)}$fgText$beaconText", style = MonoTabular.copy(fontSize = 10.sp, color = TextMuted))
        }
        Column(horizontalAlignment = Alignment.End) {
            Text("${gp.attempts}×", style = MonoTabular.copy(fontSize = 14.sp, fontWeight = FontWeight.Bold, color = scoreColor))
            Text("score ${gp.ghostScore}", fontSize = 9.sp, color = TextMuted)
        }
    }
}

@Composable
private fun EmptyRadarCard(title: String, subtitle: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(PanelSlate)
            .border(1.dp, PanelStroke, RoundedCornerShape(16.dp))
            .padding(22.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Icon(NetPulseIcons.Radar, contentDescription = null, tint = RadarCyan.copy(alpha = 0.65f), modifier = Modifier.size(34.dp))
        Spacer(Modifier.height(10.dp))
        Text(title, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary)
        Spacer(Modifier.height(4.dp))
        Text(subtitle, fontSize = 11.5.sp, color = TextSecondary, lineHeight = 16.sp)
    }
}
