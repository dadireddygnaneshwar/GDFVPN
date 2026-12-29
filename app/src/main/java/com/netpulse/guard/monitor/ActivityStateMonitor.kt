package com.netpulse.guard.monitor

import android.content.Context
import android.media.AudioManager
import android.media.AudioPlaybackConfiguration
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors

// Zero-polling event-driven monitor for active media playback and voice/VoIP calls.
// Suspends Screen-Off Blackout when streaming audio or on a live call.
class ActivityStateMonitor(
    context: Context,
    private val onStateChanged: (mediaActive: Boolean, mediaUid: Int, callActive: Boolean, callUid: Int) -> Unit
) {
    private val audioManager = context.applicationContext.getSystemService(Context.AUDIO_SERVICE) as AudioManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor()

    private var registered = false
    private var lastMedia = false
    private var lastCall = false

    private val playbackCallback = object : AudioManager.AudioPlaybackCallback() {
        override fun onPlaybackConfigChanged(configs: MutableList<AudioPlaybackConfiguration>?) {
            pushIfChanged(force = false)
        }
    }

    private val modeListener: Any? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        AudioManager.OnModeChangedListener { pushIfChanged(force = false) }
    } else null

    fun start() {
        if (registered) return
        runCatching {
            audioManager.registerAudioPlaybackCallback(playbackCallback, mainHandler)
        }
        val listener = modeListener
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && listener is AudioManager.OnModeChangedListener) {
            runCatching { audioManager.addOnModeChangedListener(executor, listener) }
        }
        registered = true
        pushIfChanged(force = true)
    }

    fun stop() {
        if (!registered) return
        runCatching { audioManager.unregisterAudioPlaybackCallback(playbackCallback) }
        val listener = modeListener
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && listener is AudioManager.OnModeChangedListener) {
            runCatching { audioManager.removeOnModeChangedListener(listener) }
        }
        registered = false
    }

    fun refreshNow() {
        pushIfChanged(force = true)
    }

    private fun pushIfChanged(force: Boolean) {
        val mediaActive = runCatching {
            audioManager.isMusicActive || audioManager.activePlaybackConfigurations.isNotEmpty()
        }.getOrDefault(false)
        val mode = runCatching { audioManager.mode }.getOrDefault(AudioManager.MODE_NORMAL)
        val callActive = (mode == AudioManager.MODE_IN_CALL || mode == AudioManager.MODE_IN_COMMUNICATION)

        if (force || mediaActive != lastMedia || callActive != lastCall) {
            lastMedia = mediaActive
            lastCall = callActive
            // UID -1 lets native engine protect apps flagged PKG_FLAG_MEDIA_COMMS while active
            onStateChanged(mediaActive, -1, callActive, -1)
        }
    }
}
