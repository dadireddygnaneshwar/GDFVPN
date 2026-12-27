package com.netpulse.guard.monitor

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class ScreenStateMonitor(
    context: Context,
    private val sleepShieldEnabledProvider: () -> Boolean,
    private val graceSecondsProvider: () -> Int,
    private val onStateChanged: (isScreenOff: Boolean, sleepShieldActive: Boolean) -> Unit
) {
    private val appCtx = context.applicationContext
    private val powerManager = appCtx.getSystemService(Context.POWER_SERVICE) as PowerManager
    private val handler = Handler(Looper.getMainLooper())

    private val _isScreenOff = MutableStateFlow(!powerManager.isInteractive)
    val isScreenOff: StateFlow<Boolean> = _isScreenOff.asStateFlow()

    private val _sleepShieldActive = MutableStateFlow(false)
    val sleepShieldActive: StateFlow<Boolean> = _sleepShieldActive.asStateFlow()

    private var registered = false

    private val activateSleepRunnable = Runnable {
        if (_isScreenOff.value && sleepShieldEnabledProvider()) {
            _sleepShieldActive.value = true
            onStateChanged(true, true)
        }
    }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> handleScreenOff()
                Intent.ACTION_SCREEN_ON -> handleScreenOn()
            }
        }
    }

    fun start() {
        if (registered) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        appCtx.registerReceiver(receiver, filter)
        registered = true
        if (!powerManager.isInteractive) {
            handleScreenOff()
        } else {
            handleScreenOn()
        }
    }

    fun stop() {
        handler.removeCallbacks(activateSleepRunnable)
        if (!registered) return
        runCatching { appCtx.unregisterReceiver(receiver) }
        registered = false
    }

    fun refreshPolicy() {
        if (!_isScreenOff.value) {
            handler.removeCallbacks(activateSleepRunnable)
            _sleepShieldActive.value = false
            onStateChanged(false, false)
        } else if (!sleepShieldEnabledProvider()) {
            handler.removeCallbacks(activateSleepRunnable)
            _sleepShieldActive.value = false
            onStateChanged(true, false)
        } else if (!_sleepShieldActive.value) {
            scheduleGraceTimer()
        }
    }

    private fun handleScreenOff() {
        _isScreenOff.value = true
        handler.removeCallbacks(activateSleepRunnable)
        if (sleepShieldEnabledProvider()) {
            val graceSec = graceSecondsProvider().coerceAtLeast(0)
            if (graceSec == 0) {
                _sleepShieldActive.value = true
                onStateChanged(true, true)
            } else {
                _sleepShieldActive.value = false
                onStateChanged(true, false)
                handler.postDelayed(activateSleepRunnable, graceSec * 1000L)
            }
        } else {
            _sleepShieldActive.value = false
            onStateChanged(true, false)
        }
    }

    private fun handleScreenOn() {
        handler.removeCallbacks(activateSleepRunnable)
        _isScreenOff.value = false
        _sleepShieldActive.value = false
        onStateChanged(false, false)
    }

    private fun scheduleGraceTimer() {
        handler.removeCallbacks(activateSleepRunnable)
        val graceSec = graceSecondsProvider().coerceAtLeast(0)
        if (graceSec == 0) {
            _sleepShieldActive.value = true
            onStateChanged(true, true)
        } else {
            handler.postDelayed(activateSleepRunnable, graceSec * 1000L)
        }
    }
}
