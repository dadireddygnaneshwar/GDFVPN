package com.netpulse.guard.ui.screens

import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netpulse.guard.data.HostsParser
import com.netpulse.guard.model.DnsBlockMode
import com.netpulse.guard.model.EngineStatsSnapshot
import com.netpulse.guard.model.FirewallMode
import com.netpulse.guard.model.FirewallSettings
import com.netpulse.guard.model.NetworkSnapshot
import com.netpulse.guard.model.UpstreamDnsMode
import com.netpulse.guard.ui.components.formatBytes
import com.netpulse.guard.ui.theme.BlockedCrimson
import com.netpulse.guard.ui.theme.MonoTabular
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
fun EngineSettingsScreen(
    settings: FirewallSettings,
    network: NetworkSnapshot,
    stats: EngineStatsSnapshot,
    onUpdateSettings: ((FirewallSettings) -> FirewallSettings) -> Unit,
    onExportRulesJson: () -> Unit,
    onExportLogsCsv: () -> Unit
) {
    val context = LocalContext.current
    val pm = remember { context.getSystemService(Context.POWER_SERVICE) as PowerManager }
    val ignoringBattery = remember {
        runCatching { pm.isIgnoringBatteryOptimizations(context.packageName) }.getOrDefault(false)
    }
    var customDnsText by remember(settings.customUpstreamDns) { mutableStateOf(settings.customUpstreamDns) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(OledBlack),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Text(
                text = "Engine & Diagnostics",
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                color = TextPrimary
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = "100% local TUN routing · zero remote servers · zero telemetry.",
                fontSize = 11.5.sp,
                color = TextSecondary
            )
        }

        // Operating Mode Cards
        item {
            Text("OPERATING MODE", fontSize = 10.5.sp, fontWeight = FontWeight.Bold, color = TextMuted)
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                EngineModeCard(
                    title = "Full Engine",
                    subtitle = "Dual-stack + DNS + SNI + Live Feed",
                    selected = settings.engineMode == FirewallMode.FULL_FIREWALL,
                    accent = ShieldEmerald,
                    modifier = Modifier.weight(1f),
                    onClick = { onUpdateSettings { it.copy(engineMode = FirewallMode.FULL_FIREWALL) } }
                )
                EngineModeCard(
                    title = "Eco DNS",
                    subtitle = "Virtual DNS only · full line speed",
                    selected = settings.engineMode == FirewallMode.ECO_DNS_ONLY,
                    accent = RadarCyan,
                    modifier = Modifier.weight(1f),
                    onClick = { onUpdateSettings { it.copy(engineMode = FirewallMode.ECO_DNS_ONLY) } }
                )
                EngineModeCard(
                    title = "Lite Mode",
                    subtitle = "Blocked apps only · min battery",
                    selected = settings.engineMode == FirewallMode.LITE_BLACKHOLE,
                    accent = WarningAmber,
                    modifier = Modifier.weight(1f),
                    onClick = { onUpdateSettings { it.copy(engineMode = FirewallMode.LITE_BLACKHOLE) } }
                )
            }
        }

        // Packet Protection Switches
        item {
            SettingsSectionCard("PROTECTION & PRIVACY") {
                ToggleRow(
                    title = "QUIC Downgrade (UDP 443)",
                    subtitle = "Fast-fails UDP:443 with ICMP Unreachable so apps downgrade to TCP:443 SNI inspection",
                    checked = settings.blockQuic,
                    accent = RadarCyan,
                    onCheckedChange = { v -> onUpdateSettings { it.copy(blockQuic = v) } }
                )
                HorizontalDivider(color = PanelStroke)
                ToggleRow(
                    title = "IPv4-Only / Smart AAAA Suppression",
                    subtitle = "Off = True Dual-Stack 5G. On = replies NODATA to DNS AAAA queries for instant IPv4 fallback",
                    checked = settings.suppressIpv6Aaaa,
                    accent = ShieldEmerald,
                    onCheckedChange = { v -> onUpdateSettings { it.copy(suppressIpv6Aaaa = v) } }
                )
                HorizontalDivider(color = PanelStroke)
                ToggleRow(
                    title = "Strict DNS Guard (DoT / DoH)",
                    subtitle = "Blocks TCP/UDP:853 and known public DoH bootstrap IPs for non-exempt apps",
                    checked = settings.strictDnsGuard,
                    accent = BlockedCrimson,
                    onCheckedChange = { v -> onUpdateSettings { it.copy(strictDnsGuard = v) } }
                )
                HorizontalDivider(color = PanelStroke)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("DNS Block Reply", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        for (m in DnsBlockMode.entries) {
                            OptionPill(m.label, settings.dnsBlockMode == m, ShieldEmerald) {
                                onUpdateSettings { it.copy(dnsBlockMode = m) }
                            }
                        }
                    }
                }
                HorizontalDivider(color = PanelStroke)
                ToggleRow(
                    title = "Auto-Start on Boot",
                    subtitle = "Resume local firewall after device reboot if previously active",
                    checked = settings.autoStartOnBoot,
                    accent = WarningAmber,
                    onCheckedChange = { v -> onUpdateSettings { it.copy(autoStartOnBoot = v) } }
                )
            }
        }

        // Sleep Shield
        item {
            SettingsSectionCard("GLOBAL SLEEP SHIELD") {
                ToggleRow(
                    title = "Block Background Data When Locked",
                    subtitle = "Cuts non-exempt user apps after grace delay once screen turns off",
                    checked = settings.sleepShieldEnabled,
                    accent = WarningAmber,
                    onCheckedChange = { v -> onUpdateSettings { it.copy(sleepShieldEnabled = v) } }
                )
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("Grace delay:", fontSize = 11.5.sp, color = TextSecondary)
                    for (sec in listOf(0, 30, 60, 180)) {
                        OptionPill("${sec}s", settings.sleepShieldGraceSec == sec, WarningAmber) {
                            onUpdateSettings { it.copy(sleepShieldGraceSec = sec) }
                        }
                    }
                }
            }
        }

        // Upstream DNS Selector
        item {
            SettingsSectionCard("UPSTREAM DNS") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    for (mode in UpstreamDnsMode.entries) {
                        OptionPill(mode.label, settings.upstreamDnsMode == mode, RadarCyan) {
                            onUpdateSettings { it.copy(upstreamDnsMode = mode) }
                        }
                    }
                }
                if (settings.upstreamDnsMode == UpstreamDnsMode.CUSTOM) {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = customDnsText,
                            onValueChange = { customDnsText = it },
                            placeholder = { Text("IPv4 or IPv6 address", fontSize = 12.sp, color = TextMuted) },
                            singleLine = true,
                            shape = RoundedCornerShape(10.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedContainerColor = PanelElevated,
                                unfocusedContainerColor = PanelElevated,
                                focusedBorderColor = RadarCyan,
                                unfocusedBorderColor = PanelStroke,
                                focusedTextColor = TextPrimary,
                                unfocusedTextColor = TextPrimary
                            ),
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedButton(
                            onClick = {
                                HostsParser.parseIpv4OrIpv6(customDnsText)?.let { validIp ->
                                    onUpdateSettings { it.copy(customUpstreamDns = validIp) }
                                }
                            }
                        ) {
                            Text("Save", fontSize = 12.sp, color = RadarCyan)
                        }
                    }
                }
            }
        }

        // Diagnostics & Health
        item {
            SettingsSectionCard("HEALTH & LIVE ENGINE COUNTERS") {
                DiagRow(
                    label = "Private DNS",
                    value = if (network.isPrivateDnsActive && !network.privateDnsServerName.isNullOrBlank()) {
                        "Conflict (${network.privateDnsServerName})"
                    } else "OK (Automatic / Off)",
                    color = if (network.isPrivateDnsActive && !network.privateDnsServerName.isNullOrBlank()) {
                        WarningAmber
                    } else ShieldEmerald
                )
                DiagRow(
                    label = "Battery Optimization",
                    value = if (ignoringBattery) "Unrestricted" else "Optimized",
                    color = if (ignoringBattery) ShieldEmerald else WarningAmber
                )
                val hasUsage = remember {
                    com.netpulse.guard.monitor.UsageStatsHelper.hasUsageAccess(context)
                }
                DiagRow(
                    label = "Usage Access (Optional)",
                    value = if (hasUsage) "Active (>15m scoring)" else "Off (Screen-off only)",
                    color = if (hasUsage) ShieldEmerald else TextSecondary
                )
                DiagRow(
                    label = "Active Sessions",
                    value = "TCP ${stats.activeTcp} · UDP ${stats.activeUdp}",
                    color = RadarCyan
                )
                DiagRow(
                    label = "DNS / SNI Blocks",
                    value = "${stats.dnsBlocked} DNS · ${stats.sniBlocked} SNI",
                    color = BlockedCrimson
                )
                DiagRow(
                    label = "Throughput (Session)",
                    value = "↑↓ ${formatBytes(stats.bytesAllowed)} · ✕ ${formatBytes(stats.bytesBlocked)}",
                    color = TextPrimary
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            runCatching { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
                        },
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(vertical = 7.dp, horizontal = 4.dp)
                    ) {
                        Text("Always-On", fontSize = 10.5.sp, color = RadarCyan)
                    }
                    OutlinedButton(
                        onClick = {
                            runCatching { context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                        },
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(vertical = 7.dp, horizontal = 4.dp)
                    ) {
                        Text("Battery", fontSize = 10.5.sp, color = WarningAmber)
                    }
                    OutlinedButton(
                        onClick = {
                            runCatching { context.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
                        },
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(vertical = 7.dp, horizontal = 4.dp)
                    ) {
                        Text("Usage", fontSize = 10.5.sp, color = ShieldEmerald)
                    }
                }
            }
        }

        // Storage Retention & Export
        item {
            SettingsSectionCard("LOCAL AUDIT STORAGE") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Log Retention", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OptionPill("24h", settings.retentionHours == 24, ShieldEmerald) {
                            onUpdateSettings { it.copy(retentionHours = 24) }
                        }
                        OptionPill("7d", settings.retentionHours == 168, ShieldEmerald) {
                            onUpdateSettings { it.copy(retentionHours = 168) }
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onExportRulesJson, modifier = Modifier.weight(1f)) {
                        Text("Export Rules JSON", fontSize = 11.5.sp, color = ShieldEmerald)
                    }
                    OutlinedButton(onClick = onExportLogsCsv, modifier = Modifier.weight(1f)) {
                        Text("Export Logs CSV", fontSize = 11.5.sp, color = RadarCyan)
                    }
                }
            }
        }

        // About & Author Credit
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(PanelSlate)
                    .border(1.dp, PanelStroke, RoundedCornerShape(14.dp))
                    .padding(13.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Text("ABOUT", fontSize = 10.5.sp, fontWeight = FontWeight.Bold, color = TextMuted)
                Text(
                    "NetPulse Guard v1.1.0",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TextPrimary
                )
                Text(
                    "Made by Dadireddy Gnaneshwar Reddy (GD)",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = ShieldEmerald
                )
                Text(
                    "Local-only Android VpnService firewall · GNU GPLv3 · Zero servers · Zero telemetry",
                    fontSize = 10.5.sp,
                    color = TextSecondary
                )
            }
        }
    }
}

@Composable
private fun EngineModeCard(
    title: String,
    subtitle: String,
    selected: Boolean,
    accent: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(if (selected) accent.copy(alpha = 0.14f) else PanelSlate)
            .border(1.2.dp, if (selected) accent else PanelStroke, RoundedCornerShape(14.dp))
            .clickable { onClick() }
            .padding(12.dp)
    ) {
        Text(title, fontSize = 14.sp, fontWeight = FontWeight.Bold, color = if (selected) accent else TextPrimary)
        Spacer(Modifier.height(4.dp))
        Text(subtitle, fontSize = 10.5.sp, color = TextSecondary, lineHeight = 14.sp)
    }
}

@Composable
private fun SettingsSectionCard(title: String, content: @Composable () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(PanelSlate)
            .border(1.dp, PanelStroke, RoundedCornerShape(14.dp))
            .padding(13.dp)
    ) {
        Text(title, fontSize = 10.5.sp, fontWeight = FontWeight.Bold, color = TextMuted)
        Spacer(Modifier.height(8.dp))
        content()
    }
}

@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    accent: Color,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary)
            Text(subtitle, fontSize = 11.sp, color = TextSecondary, lineHeight = 14.sp)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(checkedTrackColor = accent, checkedThumbColor = OledBlack)
        )
    }
}

@Composable
private fun OptionPill(label: String, selected: Boolean, accent: Color, onClick: () -> Unit) {
    Text(
        text = label,
        fontSize = 11.sp,
        fontWeight = FontWeight.SemiBold,
        color = if (selected) OledBlack else TextSecondary,
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(if (selected) accent else PanelElevated)
            .border(1.dp, if (selected) accent else PanelStroke, RoundedCornerShape(999.dp))
            .clickable { onClick() }
            .padding(horizontal = 10.dp, vertical = 5.dp)
    )
}

@Composable
private fun DiagRow(label: String, value: String, color: Color) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, fontSize = 11.5.sp, color = TextSecondary)
        Text(value, style = MonoTabular.copy(fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, color = color))
    }
}
