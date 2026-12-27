package com.netpulse.guard.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.netpulse.guard.NetPulseApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val app = context.applicationContext as? NetPulseApp ?: return
        val prefs = app.prefs
        if (prefs.settings.value.autoStartOnBoot && prefs.wasFirewallEnabled) {
            if (VpnService.prepare(context) == null) {
                NetPulseVpnService.sendAction(context, NetPulseVpnService.ACTION_START)
            }
        }
    }
}
