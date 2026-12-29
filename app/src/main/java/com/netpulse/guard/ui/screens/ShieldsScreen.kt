package com.netpulse.guard.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netpulse.guard.data.HostsParser
import com.netpulse.guard.engine.NativeEngine
import com.netpulse.guard.model.ShieldCounts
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

@Composable
fun ShieldsScreen(
    shieldMask: Int,
    shieldCounts: ShieldCounts,
    globalBlocklist: Set<String>,
    globalAllowlist: Set<String>,
    importedLists: Set<String>,
    onToggleShield: (Int) -> Unit,
    onAddBlockDomain: (String) -> Unit,
    onRemoveBlockDomain: (String) -> Unit,
    onAddAllowDomain: (String) -> Unit,
    onRemoveAllowDomain: (String) -> Unit,
    onImportHostsFile: () -> Unit,
    onDeleteImportedList: (String) -> Unit
) {
    var domainInput by remember { mutableStateOf("") }
    var inputError by remember { mutableStateOf<String?>(null) }
    var addAsAllow by remember { mutableStateOf(false) }
    var showAllowTab by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(OledBlack),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Text(
                text = "Domain Shields",
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                color = TextPrimary
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = "${shieldCounts.total} tiered rules mapped zero-copy via POSIX mmap (rules_tiered.bin).",
                fontSize = 11.5.sp,
                color = TextSecondary
            )
            if (shieldCounts.tier0 + shieldCounts.tier1 + shieldCounts.tier2 > 0) {
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(PanelSlate)
                        .border(1.dp, PanelStroke, RoundedCornerShape(12.dp))
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("T0 Safe\n${shieldCounts.tier0}", style = MonoTabular.copy(fontSize = 10.sp, color = ShieldEmerald, lineHeight = 13.sp))
                    Text("T1 Ads\n${shieldCounts.tier1}", style = MonoTabular.copy(fontSize = 10.sp, color = BlockedCrimson, lineHeight = 13.sp))
                    Text("T2 3rd-P\n${shieldCounts.tier2}", style = MonoTabular.copy(fontSize = 10.sp, color = WarningAmber, lineHeight = 13.sp))
                    Text("T3 Strict\n${shieldCounts.tier3}", style = MonoTabular.copy(fontSize = 10.sp, color = RadarCyan, lineHeight = 13.sp))
                    Text("CDN\n${shieldCounts.cdnSkip}", style = MonoTabular.copy(fontSize = 10.sp, color = TextSecondary, lineHeight = 13.sp))
                }
            }
        }

        // 5 Category Shield Cards
        item {
            ShieldToggleCard(
                title = "Ads & Popups",
                subtitle = "Banner networks, interstitials, pop-unders, video ad servers",
                count = shieldCounts.ads,
                accent = BlockedCrimson,
                enabled = (shieldMask and NativeEngine.CAT_ADS) != 0,
                onToggle = { onToggleShield(NativeEngine.CAT_ADS) }
            )
        }
        item {
            ShieldToggleCard(
                title = "Analytics & Telemetry",
                subtitle = "Firebase Analytics, AppsFlyer, Adjust, Branch, crash/metrics SDKs",
                count = shieldCounts.trackers,
                accent = WarningAmber,
                enabled = (shieldMask and NativeEngine.CAT_TRACKERS) != 0,
                onToggle = { onToggleShield(NativeEngine.CAT_TRACKERS) }
            )
        }
        item {
            ShieldToggleCard(
                title = "Social Trackers",
                subtitle = "Meta Graph/Pixel, TikTok, LinkedIn, X/Twitter, Pinterest, Snapchat beacons",
                count = shieldCounts.social,
                accent = RadarCyan,
                enabled = (shieldMask and NativeEngine.CAT_SOCIAL) != 0,
                onToggle = { onToggleShield(NativeEngine.CAT_SOCIAL) }
            )
        }
        item {
            ShieldToggleCard(
                title = "OEM & OS Telemetry",
                subtitle = "Xiaomi/MIUI, Samsung, OnePlus/Oppo/ColorOS, Vivo, Google metrics",
                count = shieldCounts.oem,
                accent = RadarCyan,
                enabled = (shieldMask and NativeEngine.CAT_OEM) != 0,
                onToggle = { onToggleShield(NativeEngine.CAT_OEM) }
            )
        }
        item {
            ShieldToggleCard(
                title = "Malware & Crypto",
                subtitle = "Known phishing lures, cryptominers, droppers, and malicious redirectors",
                count = shieldCounts.malware,
                accent = ShieldEmerald,
                enabled = (shieldMask and NativeEngine.CAT_MALWARE) != 0,
                onToggle = { onToggleShield(NativeEngine.CAT_MALWARE) }
            )
        }

        // Quick-Add Custom Domain
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(PanelSlate)
                    .border(1.dp, PanelStroke, RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("QUICK-ADD DOMAIN RULE", fontSize = 10.5.sp, fontWeight = FontWeight.Bold, color = TextMuted)
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it; inputError = null },
                    placeholder = { Text("e.g. ads.example.com", color = TextMuted, fontSize = 13.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(10.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = PanelElevated,
                        unfocusedContainerColor = PanelElevated,
                        focusedBorderColor = if (addAsAllow) ShieldEmerald else BlockedCrimson,
                        unfocusedBorderColor = PanelStroke,
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
                inputError?.let {
                    Text(it, fontSize = 11.sp, color = BlockedCrimson)
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        ModeChip("Block", !addAsAllow, BlockedCrimson) { addAsAllow = false }
                        ModeChip("Allow", addAsAllow, ShieldEmerald) { addAsAllow = true }
                    }
                    Button(
                        onClick = {
                            val norm = HostsParser.normalizeDomain(domainInput)
                            if (norm == null) {
                                inputError = "Enter a valid hostname (e.g. tracker.example.com)"
                            } else {
                                if (addAsAllow) onAddAllowDomain(norm) else onAddBlockDomain(norm)
                                domainInput = ""
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (addAsAllow) ShieldEmerald else BlockedCrimson
                        ),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                    ) {
                        Icon(NetPulseIcons.Plus, contentDescription = null, modifier = Modifier.size(16.dp), tint = if (addAsAllow) OledBlack else Color.White)
                        Spacer(Modifier.width(4.dp))
                        Text("Add", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = if (addAsAllow) OledBlack else Color.White)
                    }
                }
            }
        }

        // Local Hosts / Adblock Import
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(PanelSlate)
                    .border(1.dp, PanelStroke, RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("LOCAL LIST IMPORT (OFFLINE)", fontSize = 10.5.sp, fontWeight = FontWeight.Bold, color = TextMuted)
                        Text("Import .txt hosts or Adblock domain files from storage", fontSize = 11.sp, color = TextSecondary)
                    }
                    OutlinedButton(onClick = onImportHostsFile, contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)) {
                        Icon(NetPulseIcons.Upload, contentDescription = null, tint = RadarCyan, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Import", fontSize = 11.5.sp, color = RadarCyan)
                    }
                }
                if (importedLists.isNotEmpty()) {
                    for (name in importedLists) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(PanelElevated)
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(name, style = MonoTabular.copy(fontSize = 11.5.sp, color = TextPrimary), modifier = Modifier.weight(1f))
                            Icon(
                                NetPulseIcons.Trash,
                                contentDescription = "Delete",
                                tint = BlockedCrimson,
                                modifier = Modifier
                                    .size(16.dp)
                                    .clickable { onDeleteImportedList(name) }
                            )
                        }
                    }
                }
            }
        }

        // Global Allow / Block List Viewer
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ModeChip("Blocklist (${globalBlocklist.size})", !showAllowTab, BlockedCrimson) { showAllowTab = false }
                ModeChip("Allowlist (${globalAllowlist.size})", showAllowTab, ShieldEmerald) { showAllowTab = true }
            }
        }

        val shownList = if (showAllowTab) globalAllowlist.toList() else globalBlocklist.toList()
        if (shownList.isEmpty()) {
            item {
                Text(
                    text = if (showAllowTab) "No custom allowlisted domains yet." else "No custom blocklisted domains yet.",
                    fontSize = 12.sp,
                    color = TextMuted,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 6.dp)
                )
            }
        } else {
            items(shownList, key = { "${if (showAllowTab) "a" else "b"}:$it" }) { domain ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(PanelSlate)
                        .border(1.dp, PanelStroke, RoundedCornerShape(10.dp))
                        .padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = domain,
                        style = MonoTabular.copy(
                            fontSize = 12.sp,
                            color = if (showAllowTab) ShieldEmerald else BlockedCrimson
                        ),
                        modifier = Modifier.weight(1f)
                    )
                    Icon(
                        NetPulseIcons.Close,
                        contentDescription = "Remove",
                        tint = TextSecondary,
                        modifier = Modifier
                            .size(17.dp)
                            .clickable {
                                if (showAllowTab) onRemoveAllowDomain(domain) else onRemoveBlockDomain(domain)
                            }
                    )
                }
            }
        }
    }
}

@Composable
private fun ShieldToggleCard(
    title: String,
    subtitle: String,
    count: Int,
    accent: Color,
    enabled: Boolean,
    onToggle: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(PanelSlate)
            .border(1.dp, if (enabled) accent.copy(alpha = 0.4f) else PanelStroke, RoundedCornerShape(14.dp))
            .clickable { onToggle() }
            .padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = NetPulseIcons.Shield,
            contentDescription = null,
            tint = if (enabled) accent else TextMuted,
            modifier = Modifier.size(22.dp)
        )
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(title, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary)
                Text(
                    text = "$count",
                    style = MonoTabular.copy(fontSize = 10.5.sp, color = if (enabled) accent else TextMuted)
                )
            }
            Text(subtitle, fontSize = 11.sp, color = TextSecondary, lineHeight = 14.sp)
        }
        Spacer(Modifier.width(8.dp))
        Switch(
            checked = enabled,
            onCheckedChange = { onToggle() },
            colors = SwitchDefaults.colors(
                checkedTrackColor = accent,
                checkedThumbColor = OledBlack
            )
        )
    }
}

@Composable
private fun ModeChip(label: String, selected: Boolean, accent: Color, onClick: () -> Unit) {
    Text(
        text = label,
        fontSize = 11.5.sp,
        fontWeight = FontWeight.SemiBold,
        color = if (selected) OledBlack else TextSecondary,
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(if (selected) accent else PanelElevated)
            .border(1.dp, if (selected) accent else PanelStroke, RoundedCornerShape(999.dp))
            .clickable { onClick() }
            .padding(horizontal = 11.dp, vertical = 5.dp)
    )
}
