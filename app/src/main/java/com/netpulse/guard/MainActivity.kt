package com.netpulse.guard

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Icon
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.netpulse.guard.model.AppInfo
import com.netpulse.guard.model.AppRuleFlags
import com.netpulse.guard.model.FirewallSettings
import com.netpulse.guard.model.RadarFilter
import com.netpulse.guard.service.NetPulseVpnService
import com.netpulse.guard.ui.screens.AppsMatrixScreen
import com.netpulse.guard.ui.screens.EngineSettingsScreen
import com.netpulse.guard.ui.screens.RadarScreen
import com.netpulse.guard.ui.screens.ShieldsScreen
import com.netpulse.guard.ui.theme.NetPulseIcons
import com.netpulse.guard.ui.theme.NetPulseTheme
import com.netpulse.guard.ui.theme.OledBlack
import com.netpulse.guard.ui.theme.PanelSlate
import com.netpulse.guard.ui.theme.PanelStroke
import com.netpulse.guard.ui.theme.ShieldEmerald
import com.netpulse.guard.ui.theme.TextMuted
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class NavTab(val label: String, val icon: ImageVector) {
    RADAR("Radar", NetPulseIcons.Radar),
    APPS("Apps", NetPulseIcons.Apps),
    SHIELDS("Shields", NetPulseIcons.Shield),
    ENGINE("Engine", NetPulseIcons.Engine)
}

class MainActivity : ComponentActivity() {
    private lateinit var app: NetPulseApp

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startFirewallService()
        } else {
            Toast.makeText(this, "VPN permission is required for local firewall filtering.", Toast.LENGTH_SHORT).show()
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        requestVpnAndStart()
    }

    private val importListLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        val displayName = queryDisplayName(uri) ?: "imported_list.txt"
        val count = app.blocklists.importLocalList(uri, displayName)
        Toast.makeText(this, "Imported $count domains from $displayName", Toast.LENGTH_SHORT).show()
        reloadRulesIfNeeded()
    }

    private val exportCsvLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/csv")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching {
            val csv = app.radarDb.exportCsv()
            contentResolver.openOutputStream(uri)?.use { it.write(csv.toByteArray(Charsets.UTF_8)) }
            Toast.makeText(this, "Exported radar logs CSV", Toast.LENGTH_SHORT).show()
        }.onFailure {
            Toast.makeText(this, "Export failed: ${it.message}", Toast.LENGTH_SHORT).show()
        }
    }

    private val exportJsonLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching {
            val json = app.prefs.exportRulesJson()
            contentResolver.openOutputStream(uri)?.use { it.write(json.toByteArray(Charsets.UTF_8)) }
            Toast.makeText(this, "Exported firewall rules JSON", Toast.LENGTH_SHORT).show()
        }.onFailure {
            Toast.makeText(this, "Export failed: ${it.message}", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onStart() {
        super.onStart()
        app.controller.isUiVisible = true
    }

    override fun onStop() {
        app.controller.isUiVisible = false
        super.onStop()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        app = application as NetPulseApp
        app.controller.refreshFromDatabase()
        app.controller.preloadBlocklistCountIfNeeded()

        if (intent?.getBooleanExtra(EXTRA_START_VPN, false) == true) {
            toggleFirewall()
        }

        setContent {
            NetPulseTheme {
                val scope = rememberCoroutineScope()
                var currentTab by remember { mutableStateOf(NavTab.RADAR) }
                var activeFilter by remember { mutableStateOf(RadarFilter.ALL) }
                var installedApps by remember { mutableStateOf<List<AppInfo>>(emptyList()) }
                var pendingInspectUid by remember { mutableStateOf<Int?>(null) }

                val stats by app.controller.stats.collectAsState()
                val network by app.controller.network.collectAsState()
                val blockedToday by app.controller.blockedToday.collectAsState()
                val ghostPingsToday by app.controller.ghostPingsToday.collectAsState()
                val blockedByUid by app.controller.blockedByUid.collectAsState()
                val bgChatterByUid by app.controller.bgChatterByUid.collectAsState()
                val events by app.controller.recentEvents.collectAsState()
                val sparkline by app.controller.sparkline.collectAsState()
                val ghostRanking by app.controller.topGhostPings.collectAsState()
                val activeAlerts by app.controller.activeAlerts.collectAsState()
                val breakagesToday by app.controller.breakagesToday.collectAsState()
                val activeForegroundUid by app.controller.activeForegroundUid.collectAsState()

                val settings by app.prefs.settings.collectAsState()
                val appRules by app.prefs.appRules.collectAsState()
                val observeStartTimes by app.prefs.observeStartTimes.collectAsState()
                val breakGlassEntries by app.prefs.breakGlass.collectAsState()
                val falsePositiveSuggestions by app.prefs.falsePositiveSuggestions.collectAsState()
                val globalAllow by app.prefs.globalAllowlist.collectAsState()
                val globalBlock by app.prefs.globalBlocklist.collectAsState()
                val appDomainRules by app.prefs.appDomainRules.collectAsState()
                val importedLists by app.prefs.importedListNames.collectAsState()
                val shieldCounts by app.blocklists.shieldCounts.collectAsState()
                var openRepairSignal by remember { mutableStateOf(intent?.getBooleanExtra(EXTRA_OPEN_REPAIR, false) == true) }

                LaunchedEffect(Unit) {
                    installedApps = withContext(Dispatchers.IO) { app.appInfos.getInstalledApps() }
                }

                val updateSettingsAction: ((FirewallSettings) -> FirewallSettings) -> Unit = { transform ->
                    val prev = app.prefs.settings.value
                    app.prefs.updateSettings(transform)
                    val next = app.prefs.settings.value
                    if (stats.isRunning) {
                        if (prev.engineMode != next.engineMode) {
                            NetPulseVpnService.sendAction(this@MainActivity, NetPulseVpnService.ACTION_RESTART)
                        } else {
                            NetPulseVpnService.sendAction(this@MainActivity, NetPulseVpnService.ACTION_RELOAD_RULES)
                        }
                    }
                }

                val updateAppRuleAction: (Int, AppRuleFlags) -> Unit = { uid, flags ->
                    val prev = app.prefs.appRules.value[uid] ?: AppRuleFlags()
                    app.prefs.setAppRule(uid, flags)
                    if (stats.isRunning) {
                        if (prev.bypassVpn != flags.bypassVpn || settings.engineMode == com.netpulse.guard.model.FirewallMode.LITE_BLACKHOLE) {
                            NetPulseVpnService.sendAction(this@MainActivity, NetPulseVpnService.ACTION_RESTART)
                        } else {
                            NetPulseVpnService.sendAction(this@MainActivity, NetPulseVpnService.ACTION_UPDATE_APP_RULES)
                        }
                    }
                }

                val activeRulesTotal = stats.loadedDomains + globalAllow.size + globalBlock.size +
                    appRules.size + appDomainRules.size

                Scaffold(
                    containerColor = OledBlack,
                    bottomBar = {
                        NetPulseBottomBar(
                            currentTab = currentTab,
                            onSelectTab = { currentTab = it }
                        )
                    }
                ) { innerPadding ->
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                            .background(OledBlack)
                    ) {
                        when (currentTab) {
                            NavTab.RADAR -> RadarScreen(
                                stats = stats,
                                mode = settings.engineMode,
                                network = network,
                                blockedToday = blockedToday,
                                ghostPingsToday = ghostPingsToday,
                                activeRuleCount = activeRulesTotal,
                                sparkline = sparkline,
                                events = events,
                                ghostRanking = ghostRanking,
                                breakGlassEntries = breakGlassEntries,
                                activeAlerts = activeAlerts,
                                breakagesToday = breakagesToday,
                                activeForegroundUid = activeForegroundUid,
                                falsePositiveSuggestions = falsePositiveSuggestions,
                                openRepairSignal = openRepairSignal,
                                onConsumeRepairSignal = { openRepairSignal = false },
                                radarDb = app.radarDb,
                                appInfos = app.appInfos,
                                activeFilter = activeFilter,
                                onSelectFilter = {
                                    activeFilter = it
                                    app.controller.refreshFromDatabase(it)
                                },
                                onToggleFirewall = { toggleFirewall() },
                                onClearLogs = { app.controller.clearRadarLogs() },
                                onExportCsv = { exportCsvLauncher.launch("netpulse_radar.csv") },
                                onBlockDomainGlobal = { d ->
                                    app.prefs.addGlobalBlock(d)
                                    reloadRulesIfNeeded()
                                    Toast.makeText(this@MainActivity, "Blocked $d globally", Toast.LENGTH_SHORT).show()
                                },
                                onAllowDomainGlobal = { d ->
                                    app.prefs.addGlobalAllow(d)
                                    reloadRulesIfNeeded()
                                    Toast.makeText(this@MainActivity, "Allowlisted $d globally", Toast.LENGTH_SHORT).show()
                                },
                                onBlockDomainForApp = { uid, d ->
                                    app.prefs.setAppDomainRule(uid, d, false)
                                    reloadRulesIfNeeded()
                                    Toast.makeText(this@MainActivity, "Blocked $d for app", Toast.LENGTH_SHORT).show()
                                },
                                onAllowDomainForApp = { uid, d, selfHealed ->
                                    app.prefs.setAppDomainRule(uid, d, true, selfHealed)
                                    if (selfHealed) {
                                        val pkg = app.appInfos.resolveUid(uid).first
                                        app.prefs.recordScopedRepair(pkg, uid, d, "self_heal_ui")
                                    }
                                    reloadRulesIfNeeded()
                                    Toast.makeText(
                                        this@MainActivity,
                                        if (selfHealed) "Fixed $d for this app only" else "Allowed $d for app",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                },
                                onAllowBreakGlass = { uid, d, label, durMs ->
                                    app.prefs.addBreakGlass(uid, d, label, durMs)
                                    if (d.isNotEmpty() && uid >= 0) {
                                        val pkg = app.appInfos.resolveUid(uid).first
                                        app.prefs.recordScopedRepair(pkg, uid, d, "break_glass")
                                    }
                                    if (stats.isRunning) {
                                        if (d.isEmpty()) {
                                            NetPulseVpnService.sendAction(this@MainActivity, NetPulseVpnService.ACTION_RESTART)
                                        } else {
                                            reloadRulesIfNeeded()
                                        }
                                    }
                                    Toast.makeText(this@MainActivity, "Temporarily allowed $label", Toast.LENGTH_SHORT).show()
                                },
                                onRemoveBreakGlass = { bg ->
                                    app.prefs.removeBreakGlass(bg)
                                    if (stats.isRunning) {
                                        if (bg.domain.isEmpty()) {
                                            NetPulseVpnService.sendAction(this@MainActivity, NetPulseVpnService.ACTION_RESTART)
                                        } else {
                                            reloadRulesIfNeeded()
                                        }
                                    }
                                    Toast.makeText(this@MainActivity, "Revoked Break-Glass for ${bg.label}", Toast.LENGTH_SHORT).show()
                                },
                                onPromoteFalsePositive = { d ->
                                    app.prefs.promoteFalsePositiveToGlobalAllow(d)
                                    reloadRulesIfNeeded()
                                    Toast.makeText(this@MainActivity, "Promoted $d to Global Allowlist", Toast.LENGTH_SHORT).show()
                                },
                                onDismissFalsePositive = { d ->
                                    app.prefs.dismissFalsePositiveSuggestion(d)
                                },
                                onDismissAlert = { uid, dom ->
                                    app.controller.dismissAlert(uid, dom)
                                },
                                onCutAppBackground = { uid ->
                                    val cur = app.prefs.appRules.value[uid] ?: AppRuleFlags()
                                    updateAppRuleAction(uid, cur.copy(blockScreenOff = true))
                                    Toast.makeText(this@MainActivity, "Screen-off background cut enabled", Toast.LENGTH_SHORT).show()
                                },
                                onInspectApp = { uid ->
                                    pendingInspectUid = uid
                                    currentTab = NavTab.APPS
                                }
                            )

                            NavTab.APPS -> AppsMatrixScreen(
                                apps = installedApps,
                                appRules = appRules,
                                observeStartTimes = observeStartTimes,
                                appDomainRules = appDomainRules,
                                blockedByUid = blockedByUid,
                                bgChatterByUid = bgChatterByUid,
                                appInfoRepo = app.appInfos,
                                radarDb = app.radarDb,
                                pendingInspectUid = pendingInspectUid,
                                onClearPendingInspect = { pendingInspectUid = null },
                                onUpdateAppRule = updateAppRuleAction,
                                onSetAppDomainRule = { uid, d, isAllow ->
                                    app.prefs.setAppDomainRule(uid, d, isAllow)
                                    reloadRulesIfNeeded()
                                },
                                onRemoveAppDomainRule = { uid, d ->
                                    app.prefs.removeAppDomainRule(uid, d)
                                    reloadRulesIfNeeded()
                                },
                                onApplyHardenedProfile = { uid, trackerDomains ->
                                    trackerDomains.forEach { d -> app.prefs.setAppDomainRule(uid, d, false) }
                                    val cur = app.prefs.appRules.value[uid] ?: AppRuleFlags()
                                    updateAppRuleAction(uid, cur.copy(observeMode = false, blockScreenOff = true))
                                    reloadRulesIfNeeded()
                                    Toast.makeText(
                                        this@MainActivity,
                                        "Hardened profile applied (${trackerDomains.size} trackers blocked)",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                },
                                onBlockDomainGlobal = { d ->
                                    app.prefs.addGlobalBlock(d)
                                    reloadRulesIfNeeded()
                                }
                            )

                            NavTab.SHIELDS -> ShieldsScreen(
                                shieldMask = settings.shieldMask,
                                shieldCounts = shieldCounts,
                                globalBlocklist = globalBlock,
                                globalAllowlist = globalAllow,
                                importedLists = importedLists,
                                onToggleShield = { bit ->
                                    updateSettingsAction { s -> s.copy(shieldMask = s.shieldMask xor bit) }
                                },
                                onAddBlockDomain = { d ->
                                    app.prefs.addGlobalBlock(d)
                                    reloadRulesIfNeeded()
                                },
                                onRemoveBlockDomain = { d ->
                                    app.prefs.removeGlobalBlock(d)
                                    reloadRulesIfNeeded()
                                },
                                onAddAllowDomain = { d ->
                                    app.prefs.addGlobalAllow(d)
                                    reloadRulesIfNeeded()
                                },
                                onRemoveAllowDomain = { d ->
                                    app.prefs.removeGlobalAllow(d)
                                    reloadRulesIfNeeded()
                                },
                                onImportHostsFile = {
                                    importListLauncher.launch(arrayOf("text/plain", "application/octet-stream", "*/*"))
                                },
                                onDeleteImportedList = { name ->
                                    scope.launch(Dispatchers.IO) {
                                        app.blocklists.deleteImportedList(name)
                                        reloadRulesIfNeeded()
                                    }
                                }
                            )

                            NavTab.ENGINE -> EngineSettingsScreen(
                                settings = settings,
                                network = network,
                                stats = stats,
                                installedApps = installedApps,
                                appRules = appRules,
                                appDomainRules = appDomainRules,
                                onStartWatchSession = { uid ->
                                    val cur = app.prefs.appRules.value[uid] ?: AppRuleFlags()
                                    updateAppRuleAction(uid, cur.copy(observeMode = true))
                                    app.controller.setActiveForegroundUid(uid)
                                    if (stats.isRunning) {
                                        com.netpulse.guard.engine.NativeEngine.nativeSetForegroundUid(uid)
                                    }
                                    Toast.makeText(this@MainActivity, "Watching app for 60s (auto-repair active)", Toast.LENGTH_SHORT).show()
                                },
                                onUpdateSettings = updateSettingsAction,
                                onExportRulesJson = { exportJsonLauncher.launch("netpulse_rules.json") },
                                onExportLogsCsv = { exportCsvLauncher.launch("netpulse_radar.csv") }
                            )
                        }
                    }
                }
            }
        }
    }

    private fun toggleFirewall() {
        if (app.controller.stats.value.isRunning) {
            NetPulseVpnService.sendAction(this, NetPulseVpnService.ACTION_STOP)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            requestVpnAndStart()
        }
    }

    private fun requestVpnAndStart() {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnConsentLauncher.launch(prep)
        } else {
            startFirewallService()
        }
    }

    private fun startFirewallService() {
        NetPulseVpnService.sendAction(this, NetPulseVpnService.ACTION_START)
    }

    private fun reloadRulesIfNeeded() {
        if (app.controller.stats.value.isRunning) {
            NetPulseVpnService.sendAction(this, NetPulseVpnService.ACTION_RELOAD_RULES)
        }
    }

    private fun queryDisplayName(uri: android.net.Uri): String? =
        runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        }.getOrNull()

    companion object {
        const val EXTRA_START_VPN = "com.netpulse.guard.extra.START_VPN"
        const val EXTRA_OPEN_REPAIR = "com.netpulse.guard.extra.OPEN_REPAIR"
    }
}

@Composable
private fun NetPulseBottomBar(
    currentTab: NavTab,
    onSelectTab: (NavTab) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(PanelSlate)
            .border(width = 0.5.dp, color = PanelStroke)
            .windowInsetsPadding(WindowInsets.navigationBars)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(60.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically
        ) {
            for (tab in NavTab.entries) {
                val selected = tab == currentTab
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clickable { onSelectTab(tab) }
                        .padding(vertical = 8.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(
                        imageVector = tab.icon,
                        contentDescription = tab.label,
                        tint = if (selected) ShieldEmerald else TextMuted,
                        modifier = Modifier.size(21.dp)
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = tab.label,
                        fontSize = 10.5.sp,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        color = if (selected) ShieldEmerald else TextMuted
                    )
                }
            }
        }
    }
}
