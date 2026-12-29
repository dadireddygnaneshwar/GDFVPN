package com.netpulse.guard.ui.screens

import android.graphics.Bitmap
import androidx.compose.foundation.Image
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netpulse.guard.data.AppInfoRepository
import com.netpulse.guard.data.RadarDatabase
import com.netpulse.guard.model.AppDomainRule
import com.netpulse.guard.model.AppInfo
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.model.AppTrafficBreakdown
import com.netpulse.guard.model.AppsFilter
import com.netpulse.guard.ui.components.formatBytes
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsMatrixScreen(
    apps: List<AppInfo>,
    appRules: Map<Int, AppRuleFlags>,
    observeStartTimes: Map<Int, Long>,
    appDomainRules: List<AppDomainRule>,
    blockedByUid: Map<Int, Int>,
    bgChatterByUid: Map<Int, Int>,
    appInfoRepo: AppInfoRepository,
    radarDb: RadarDatabase,
    pendingInspectUid: Int?,
    onClearPendingInspect: () -> Unit,
    onUpdateAppRule: (Int, AppRuleFlags) -> Unit,
    onSetAppDomainRule: (Int, String, Boolean) -> Unit,
    onRemoveAppDomainRule: (Int, String) -> Unit,
    onApplyHardenedProfile: (Int, List<String>) -> Unit,
    onBlockDomainGlobal: (String) -> Unit
) {
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(AppsFilter.USER) }
    var selectedApp by remember { mutableStateOf<AppInfo?>(null) }

    LaunchedEffect(pendingInspectUid, apps) {
        if (pendingInspectUid != null) {
            selectedApp = apps.firstOrNull { it.uid == pendingInspectUid }
            onClearPendingInspect()
        }
    }

    val filtered = remember(apps, query, filter, appRules, bgChatterByUid) {
        val q = query.trim().lowercase()
        val base = apps.filter { app ->
            val matchText = q.isEmpty() ||
                app.label.lowercase().contains(q) ||
                app.packageName.lowercase().contains(q)
            if (!matchText) return@filter false
            val rule = appRules[app.uid] ?: AppRuleFlags()
            when (filter) {
                AppsFilter.USER -> !app.isSystem
                AppsFilter.SYSTEM -> app.isSystem
                AppsFilter.BLOCKED -> rule.hasAnyBlock || rule.bypassVpn
                AppsFilter.CRITICAL -> app.isCriticalAutoProtected
                AppsFilter.OBSERVING -> rule.observeMode
                AppsFilter.CHATTIEST -> (bgChatterByUid[app.uid] ?: 0) > 0
            }
        }
        if (filter == AppsFilter.CHATTIEST) {
            base.sortedByDescending { bgChatterByUid[it.uid] ?: 0 }
        } else {
            base
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(OledBlack)
            .padding(horizontal = 14.dp, vertical = 10.dp)
    ) {
        Text(
            text = "App Firewall Matrix",
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
            color = TextPrimary
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = "Toggle Wi-Fi, Mobile Data, or Screen-Off Lock independently per app.",
            fontSize = 11.5.sp,
            color = TextSecondary
        )
        Spacer(Modifier.height(10.dp))

        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search apps or packages...", color = TextMuted, fontSize = 13.sp) },
            leadingIcon = {
                Icon(NetPulseIcons.Search, contentDescription = null, tint = TextSecondary, modifier = Modifier.size(18.dp))
            },
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = PanelSlate,
                unfocusedContainerColor = PanelSlate,
                focusedBorderColor = RadarCyan,
                unfocusedBorderColor = PanelStroke,
                focusedTextColor = TextPrimary,
                unfocusedTextColor = TextPrimary
            ),
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(7.dp)
        ) {
            for (f in AppsFilter.entries) {
                val selected = f == filter
                Text(
                    text = f.label,
                    fontSize = 11.5.sp,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (selected) OledBlack else TextSecondary,
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(if (selected) ShieldEmerald else PanelSlate)
                        .border(1.dp, if (selected) ShieldEmerald else PanelStroke, RoundedCornerShape(999.dp))
                        .clickable { filter = f }
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                )
            }
        }
        Spacer(Modifier.height(8.dp))

        // Column header legend
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "${filtered.size} APPS",
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                color = TextMuted,
                modifier = Modifier.weight(1f)
            )
            Text("Wi-Fi", fontSize = 9.5.sp, color = TextMuted, modifier = Modifier.width(42.dp))
            Text("Cell", fontSize = 9.5.sp, color = TextMuted, modifier = Modifier.width(42.dp))
            Text("Lock", fontSize = 9.5.sp, color = TextMuted, modifier = Modifier.width(38.dp))
        }

        Spacer(Modifier.height(4.dp))
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(7.dp),
            contentPadding = PaddingValues(bottom = 12.dp)
        ) {
            items(filtered, key = { it.uid }) { app ->
                val rule = appRules[app.uid] ?: AppRuleFlags()
                AppMatrixRow(
                    app = app,
                    rule = rule,
                    blockedCount = blockedByUid[app.uid] ?: 0,
                    bgPings = bgChatterByUid[app.uid] ?: 0,
                    appInfoRepo = appInfoRepo,
                    onClickRow = { selectedApp = app },
                    onToggleWifi = { onUpdateAppRule(app.uid, rule.copy(blockWifi = !rule.blockWifi)) },
                    onToggleCell = { onUpdateAppRule(app.uid, rule.copy(blockCellular = !rule.blockCellular)) },
                    onToggleScreenOff = { onUpdateAppRule(app.uid, rule.copy(blockScreenOff = !rule.blockScreenOff)) }
                )
            }
        }
    }

    // App Detail Sheet
    selectedApp?.let { app ->
        val rule = appRules[app.uid] ?: AppRuleFlags()
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        var breakdown by remember(app.uid) { mutableStateOf<AppTrafficBreakdown?>(null) }

        LaunchedEffect(app.uid) {
            breakdown = withContext(Dispatchers.IO) { radarDb.queryAppBreakdown(app.uid) }
        }

        val overrides = remember(appDomainRules, app.uid) {
            appDomainRules.filter { it.uid == app.uid }
        }

        ModalBottomSheet(
            onDismissRequest = { selectedApp = null },
            sheetState = sheetState,
            containerColor = PanelSlate,
            contentColor = TextPrimary
        ) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp),
                contentPadding = PaddingValues(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                item {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        AppIconAvatar(app, appInfoRepo, sizeDp = 42)
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.label, fontSize = 17.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                            Text(
                                "${app.packageName} · UID ${app.uid}" +
                                    (if (app.entityName.isNotEmpty()) " · ${app.entityName}" else ""),
                                style = MonoTabular.copy(fontSize = 10.5.sp, color = TextSecondary),
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Text("SMART PROFILE", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = TextMuted)
                    Spacer(Modifier.height(5.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                        for (prof in com.netpulse.guard.model.AppSmartProfile.entries) {
                            val selected = rule.smartProfile == prof
                            val accent = when (prof) {
                                com.netpulse.guard.model.AppSmartProfile.TRANSPARENT -> WarningAmber
                                com.netpulse.guard.model.AppSmartProfile.SMART_BALANCED -> ShieldEmerald
                                com.netpulse.guard.model.AppSmartProfile.STRICT_PRIVACY -> RadarCyan
                                com.netpulse.guard.model.AppSmartProfile.OFFLINE_JAIL -> BlockedCrimson
                            }
                            Text(
                                text = prof.shortLabel,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                color = if (selected) OledBlack else TextSecondary,
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (selected) accent else PanelElevated)
                                    .border(1.dp, if (selected) accent else PanelStroke, RoundedCornerShape(8.dp))
                                    .clickable { onUpdateAppRule(app.uid, rule.withProfile(prof)) }
                                    .padding(vertical = 7.dp),
                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                            )
                        }
                    }
                }

                breakdown?.let { bd ->
                    item {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(PanelElevated)
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            MiniMetric("Blocked", bd.blockedFlows.toString(), BlockedCrimson)
                            MiniMetric("Ghost", bd.ghostPings.toString(), WarningAmber)
                            MiniMetric("Wi-Fi", formatBytes(bd.wifiBytes), RadarCyan)
                            MiniMetric("Mobile", formatBytes(bd.mobileBytes), ShieldEmerald)
                        }
                    }
                }

                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Bypass VPN / Exempt App", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("Recommended for banking or UPI apps if needed", fontSize = 11.sp, color = TextSecondary)
                        }
                        Switch(
                            checked = rule.bypassVpn,
                            onCheckedChange = { onUpdateAppRule(app.uid, rule.copy(bypassVpn = it)) },
                            colors = SwitchDefaults.colors(checkedTrackColor = WarningAmber)
                        )
                    }
                    HorizontalDivider(color = PanelStroke)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Exempt from Sleep Shield", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("Keep reachable even when global Sleep Shield locks screen", fontSize = 11.sp, color = TextSecondary)
                        }
                        Switch(
                            checked = rule.sleepExempt,
                            onCheckedChange = { onUpdateAppRule(app.uid, rule.copy(sleepExempt = it)) },
                            colors = SwitchDefaults.colors(checkedTrackColor = ShieldEmerald)
                        )
                    }
                    HorizontalDivider(color = PanelStroke)
                    var observeReport by remember(app.uid, rule.observeMode) {
                        mutableStateOf<com.netpulse.guard.model.ObserveReport?>(null)
                    }
                    val observeSince = observeStartTimes[app.uid] ?: (System.currentTimeMillis() - 86_400_000L)
                    LaunchedEffect(app.uid, rule.observeMode, observeSince) {
                        if (rule.observeMode) {
                            observeReport = withContext(Dispatchers.IO) {
                                radarDb.queryObserveReport(app.uid, observeSince)
                            }
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("24h Observe & Harden Mode", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("Logs domains passively and auto-separates trackers from core endpoints", fontSize = 11.sp, color = TextSecondary)
                        }
                        Switch(
                            checked = rule.observeMode,
                            onCheckedChange = { onUpdateAppRule(app.uid, rule.copy(observeMode = it)) },
                            colors = SwitchDefaults.colors(checkedTrackColor = RadarCyan)
                        )
                    }
                    if (rule.observeMode) {
                        val rep = observeReport
                        val elapsedHrs = ((System.currentTimeMillis() - observeSince) / 3_600_000L).coerceAtLeast(0L)
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(RadarCyan.copy(alpha = 0.08f))
                                .border(1.dp, RadarCyan.copy(alpha = 0.35f), RoundedCornerShape(10.dp))
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Text(
                                "Observing (${elapsedHrs}h / 24h) · ${rep?.coreDomains?.size ?: 0} core · ${rep?.trackerDomains?.size ?: 0} trackers",
                                style = MonoTabular.copy(fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = RadarCyan)
                            )
                            OutlinedButton(
                                onClick = {
                                    val trackerList = rep?.trackerDomains?.map { it.domain } ?: emptyList()
                                    onApplyHardenedProfile(app.uid, trackerList)
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Apply Hardened Profile", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = ShieldEmerald)
                            }
                        }
                    }
                }

                if (overrides.isNotEmpty()) {
                    item {
                        Text("PER-APP DOMAIN OVERRIDES", fontSize = 10.5.sp, fontWeight = FontWeight.Bold, color = TextMuted)
                    }
                    items(overrides, key = { "${it.uid}:${it.domain}" }) { ov ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(PanelElevated)
                                .padding(horizontal = 10.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = ov.domain,
                                style = MonoTabular.copy(fontSize = 12.sp, color = TextPrimary),
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = if (ov.isSelfHealed) "HEALED" else if (ov.isAllow) "ALLOW" else "BLOCK",
                                fontSize = 9.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = if (ov.isAllow) ShieldEmerald else BlockedCrimson
                            )
                            Spacer(Modifier.width(8.dp))
                            Icon(
                                NetPulseIcons.Close,
                                contentDescription = "Remove",
                                tint = TextSecondary,
                                modifier = Modifier
                                    .size(16.dp)
                                    .clickable { onRemoveAppDomainRule(ov.uid, ov.domain) }
                            )
                        }
                    }
                }

                item {
                    Text("CONTACTED DOMAINS", fontSize = 10.5.sp, fontWeight = FontWeight.Bold, color = TextMuted)
                }
                val domains = breakdown?.domains ?: emptyList()
                if (domains.isEmpty()) {
                    item {
                        Text("No recorded connections for this app yet.", fontSize = 12.sp, color = TextSecondary)
                    }
                } else {
                    items(domains, key = { it.domain }) { dom ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(PanelElevated)
                                .padding(10.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = dom.domain,
                                    style = MonoTabular.copy(fontSize = 12.sp, color = RadarCyan),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Text(
                                    text = "${dom.attempts} · ${dom.blockedCount} blk",
                                    style = MonoTabular.copy(
                                        fontSize = 10.5.sp,
                                        color = if (dom.blockedCount > 0) BlockedCrimson else TextSecondary
                                    )
                                )
                            }
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(
                                    onClick = { onSetAppDomainRule(app.uid, dom.domain, false) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                    modifier = Modifier.height(28.dp)
                                ) {
                                    Text("Block App", fontSize = 10.sp, color = WarningAmber)
                                }
                                OutlinedButton(
                                    onClick = { onBlockDomainGlobal(dom.domain) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                    modifier = Modifier.height(28.dp)
                                ) {
                                    Text("Block Global", fontSize = 10.sp, color = BlockedCrimson)
                                }
                                OutlinedButton(
                                    onClick = { onSetAppDomainRule(app.uid, dom.domain, true) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                    modifier = Modifier.height(28.dp)
                                ) {
                                    Text("Allow", fontSize = 10.sp, color = ShieldEmerald)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppMatrixRow(
    app: AppInfo,
    rule: AppRuleFlags,
    blockedCount: Int,
    bgPings: Int,
    appInfoRepo: AppInfoRepository,
    onClickRow: () -> Unit,
    onToggleWifi: () -> Unit,
    onToggleCell: () -> Unit,
    onToggleScreenOff: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(PanelSlate)
            .border(
                1.dp,
                if (rule.hasAnyBlock) BlockedCrimson.copy(alpha = 0.28f) else PanelStroke,
                RoundedCornerShape(12.dp)
            )
            .clickable { onClickRow() }
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        AppIconAvatar(app, appInfoRepo, sizeDp = 34)
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(
                    text = app.label,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                if (app.isCriticalAutoProtected) {
                    Text(
                        text = "BANK/UPI",
                        fontSize = 7.5.sp,
                        fontWeight = FontWeight.Bold,
                        color = ShieldEmerald,
                        modifier = Modifier
                            .clip(RoundedCornerShape(4.dp))
                            .background(ShieldEmerald.copy(alpha = 0.14f))
                            .padding(horizontal = 4.dp, vertical = 1.dp)
                    )
                }
                if (rule.offlineJail || rule.strictProfile || rule.bypassVpn) {
                    val bText = when {
                        rule.offlineJail -> "JAIL"
                        rule.strictProfile -> "STRICT"
                        else -> "PASS"
                    }
                    val bColor = when {
                        rule.offlineJail -> BlockedCrimson
                        rule.strictProfile -> RadarCyan
                        else -> WarningAmber
                    }
                    Text(
                        text = bText,
                        fontSize = 8.sp,
                        fontWeight = FontWeight.Bold,
                        color = bColor,
                        modifier = Modifier
                            .clip(RoundedCornerShape(4.dp))
                            .background(bColor.copy(alpha = 0.15f))
                            .padding(horizontal = 4.dp, vertical = 1.dp)
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                if (blockedCount > 0) {
                    Text(
                        text = "$blockedCount blocked",
                        style = MonoTabular.copy(fontSize = 10.sp, color = BlockedCrimson)
                    )
                } else {
                    Text(
                        text = app.packageName,
                        fontSize = 10.sp,
                        color = TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                }
                if (bgPings > 0) {
                    Text(
                        text = "· $bgPings bg",
                        style = MonoTabular.copy(fontSize = 10.sp, color = WarningAmber)
                    )
                }
            }
        }
        Spacer(Modifier.width(6.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            ToggleIconButton(NetPulseIcons.Wifi, blocked = rule.blockWifi, allowColor = ShieldEmerald, onClick = onToggleWifi)
            ToggleIconButton(NetPulseIcons.Cellular, blocked = rule.blockCellular, allowColor = RadarCyan, onClick = onToggleCell)
            ToggleIconButton(NetPulseIcons.ScreenOff, blocked = rule.blockScreenOff, allowColor = TextMuted, blockColor = WarningAmber, onClick = onToggleScreenOff)
        }
    }
}

@Composable
private fun ToggleIconButton(
    icon: ImageVector,
    blocked: Boolean,
    allowColor: Color,
    blockColor: Color = BlockedCrimson,
    onClick: () -> Unit
) {
    val activeColor = if (blocked) blockColor else allowColor
    Box(
        modifier = Modifier
            .size(34.dp)
            .clip(RoundedCornerShape(9.dp))
            .background(activeColor.copy(alpha = if (blocked) 0.22f else 0.10f))
            .border(1.dp, activeColor.copy(alpha = if (blocked) 0.7f else 0.28f), RoundedCornerShape(9.dp))
            .clickable { onClick() },
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = activeColor,
            modifier = Modifier.size(17.dp)
        )
    }
}

@Composable
private fun AppIconAvatar(app: AppInfo, repo: AppInfoRepository, sizeDp: Int) {
    var bmp by remember(app.packageName) { mutableStateOf<Bitmap?>(null) }
    LaunchedEffect(app.packageName) {
        bmp = repo.loadIconBitmap(app.packageName)
    }
    if (bmp != null) {
        Image(
            bitmap = bmp!!.asImageBitmap(),
            contentDescription = app.label,
            modifier = Modifier
                .size(sizeDp.dp)
                .clip(RoundedCornerShape(9.dp))
        )
    } else {
        Box(
            modifier = Modifier
                .size(sizeDp.dp)
                .clip(CircleShape)
                .background(PanelElevated)
                .border(1.dp, PanelStroke, CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = app.label.take(1).uppercase(),
                fontSize = (sizeDp * 0.42f).sp,
                fontWeight = FontWeight.Bold,
                color = RadarCyan
            )
        }
    }
}

@Composable
private fun MiniMetric(label: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = MonoTabular.copy(fontSize = 14.sp, fontWeight = FontWeight.Bold, color = color))
        Text(label, fontSize = 10.sp, color = TextSecondary)
    }
}
