package com.netpulse.guard.service

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.netpulse.guard.NetPulseApp

// Handles direct 1-tap Repair Notification actions without opening NetPulse Guard UI.
class RepairActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val app = context.applicationContext as? NetPulseApp ?: return
        val action = intent?.action ?: return
        val uid = intent.getIntExtra(EXTRA_UID, -1)
        val domain = intent.getStringExtra(EXTRA_DOMAIN).orEmpty()
        val pkg = intent.getStringExtra(EXTRA_PACKAGE).orEmpty()
        val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, 0)

        when (action) {
            ACTION_ALLOW_10M -> {
                if (uid >= 0 && domain.isNotEmpty()) {
                    app.prefs.addBreakGlass(uid, domain, "Test Fix: $domain", 10 * 60_000L)
                    app.prefs.recordScopedRepair(pkg, uid, domain, "allow_10m")
                    app.controller.dismissAlert(uid, domain)
                    NetPulseVpnService.sendAction(context, NetPulseVpnService.ACTION_RELOAD_RULES)
                }
            }
            ACTION_FIX_PERMANENT -> {
                if (uid >= 0 && domain.isNotEmpty()) {
                    app.prefs.setAppDomainRule(uid, domain, isAllow = true, isSelfHealed = true)
                    app.prefs.recordScopedRepair(pkg, uid, domain, "self_heal_permanent")
                    app.controller.dismissAlert(uid, domain)
                    NetPulseVpnService.sendAction(context, NetPulseVpnService.ACTION_RELOAD_RULES)
                }
            }
            ACTION_BLOCK_BG_NOW -> {
                if (uid >= 0) {
                    val cur = app.prefs.appRules.value[uid] ?: com.netpulse.guard.model.AppRuleFlags()
                    app.prefs.setAppRule(uid, cur.copy(blockScreenOff = true))
                    app.controller.dismissAlert(uid, domain)
                    NetPulseVpnService.sendAction(context, NetPulseVpnService.ACTION_UPDATE_APP_RULES)
                }
            }
        }
        if (notifId != 0) {
            runCatching {
                context.getSystemService(NotificationManager::class.java).cancel(notifId)
            }
        }
    }

    companion object {
        const val ACTION_ALLOW_10M = "com.netpulse.guard.repair.ALLOW_10M"
        const val ACTION_FIX_PERMANENT = "com.netpulse.guard.repair.FIX_PERMANENT"
        const val ACTION_BLOCK_BG_NOW = "com.netpulse.guard.repair.BLOCK_BG_NOW"
        const val EXTRA_UID = "uid"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_PACKAGE = "package"
        const val EXTRA_NOTIF_ID = "notif_id"
    }
}
