package com.netpulse.guard.service

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.netpulse.guard.MainActivity
import com.netpulse.guard.NetPulseApp

class NetPulseTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val app = application as NetPulseApp
        if (app.controller.stats.value.isRunning) {
            NetPulseVpnService.sendAction(this, NetPulseVpnService.ACTION_STOP)
            updateTileUi(active = false, subtitle = "Stopped")
        } else {
            val prep = VpnService.prepare(this)
            if (prep != null) {
                val launch = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    putExtra(MainActivity.EXTRA_START_VPN, true)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = android.app.PendingIntent.getActivity(
                        this, 0, launch,
                        android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(launch)
                }
            } else {
                NetPulseVpnService.sendAction(this, NetPulseVpnService.ACTION_START)
                updateTileUi(active = true, subtitle = app.prefs.settings.value.engineMode.label)
            }
        }
    }

    private fun refreshTile() {
        val app = application as NetPulseApp
        val active = app.controller.stats.value.isRunning
        val mode = app.prefs.settings.value.engineMode.label
        updateTileUi(active, if (active) mode else "Paused")
    }

    private fun updateTileUi(active: Boolean, subtitle: String) {
        qsTile?.apply {
            state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            label = "NetPulse"
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                this.subtitle = subtitle
            }
            updateTile()
        }
    }
}
