package org.shadow.app.hardware

import android.annotation.SuppressLint
import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFocusRequest
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.media.PlaybackParams
import android.media.audiofx.AcousticEchoCanceler
import android.os.Build
import android.os.PowerManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.security.ShadowDispatchers
import java.util.concurrent.atomic.AtomicBoolean
import org.shadow.app.runBestEffort

class VoiceCaptureHandle(
    private val onFinish: () -> Unit,
    private val onCancel: () -> Unit,
) {
    fun finishAndSend() = onFinish()
    fun cancelAndDiscard() = onCancel()
}

/**
 * Hardened Android 16 kHz Mono PCM Hardware Audio Engine (`PRT-14` FIXED):
 * - Requests & abandons `AudioFocusRequest` cleanly for calls & voice notes.
 * - Verifies `AudioRecord.STATE_INITIALIZED` & `AudioTrack.STATE_INITIALIZED` before starting.
 * - Uses primitive chunked `ShortArray`s (zero boxed `ArrayList<Short>` leaks) and zeroizes all PCM!
 * - Uses `PlaybackParams.setSpeed` for `1.0x / 1.5x / 2.0x` voice note speed without pitch distortion!
 * - Enforces live PTT / mute gating in `startLiveMixnetCbrLoop`!
 */
object AudioCbrEngine {
    const val SAMPLE_RATE_HZ = 16_000
    const val CBR_FRAME_SAMPLES = 6_400 // 400 ms @ 16 kHz

    @Volatile
    private var recordJob: Job? = null
    @Volatile
    private var playoutJob: Job? = null
    @Volatile
    private var groupPttPlayoutJob: Job? = null
    private val focusLock = Any()
    private var activeFocusRequest: AudioFocusRequest? = null
    private val proxLockMonitor = Any()
    private var callProximityWakeLock: PowerManager.WakeLock? = null

    fun requestVoiceFocus(context: Context, isCall: Boolean): AudioFocusRequest? {
        return runCatching {
            val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return null
            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                .build()
            val req = AudioFocusRequest.Builder(
                if (isCall) AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE
                else AudioManager.AUDIOFOCUS_GAIN_TRANSIENT
            )
                .setAudioAttributes(attrs)
                .setAcceptsDelayedFocusGain(false)
                .build()
            val prev = synchronized(focusLock) {
                val p = activeFocusRequest
                activeFocusRequest = req
                p
            }
            if (prev != null && prev !== req) {
                runBestEffort { am.abandonAudioFocusRequest(prev) }
            }
            am.requestAudioFocus(req)
            req
        }.getOrNull()
    }

    fun abandonVoiceFocus(context: Context, token: AudioFocusRequest? = null) {
        runBestEffort {
            val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return
            val toAbandon = synchronized(focusLock) {
                when {
                    token == null -> {
                        val cur = activeFocusRequest
                        activeFocusRequest = null
                        cur
                    }
                    activeFocusRequest === token -> {
                        activeFocusRequest = null
                        token
                    }
                    else -> token
                }
            }
            toAbandon?.let { am.abandonAudioFocusRequest(it) }
        }
    }

    /**
     * O1 FIX: External headset detection (Bluetooth LE/SCO, USB, or Wired) so earpiece calls
     * prefer connected headsets over the handset earpiece and avoid locking screen via proximity!
     */
    fun hasExternalHeadsetConnected(context: Context): Boolean {
        val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return false
        return runCatching {
            val externalTypes = setOf(
                AudioDeviceInfo.TYPE_BLUETOOTH_SCO,
                AudioDeviceInfo.TYPE_USB_HEADSET,
                AudioDeviceInfo.TYPE_WIRED_HEADSET,
                AudioDeviceInfo.TYPE_WIRED_HEADPHONES,
            )
            val hasBle = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                am.availableCommunicationDevices.any { it.type == AudioDeviceInfo.TYPE_BLE_HEADSET }
            if (hasBle) return@runCatching true
            am.getDevices(AudioManager.GET_DEVICES_OUTPUTS).any { it.type in externalTypes }
        }.getOrDefault(false)
    }

    /**
     * O1 FIX: Acquire `PROXIMITY_SCREEN_OFF_WAKE_LOCK` during earpiece calls (no speaker, no external
     * headset) to prevent cheek touches from hanging up or muting, and ALWAYS release when speaker
     * or headset is active or call ends!
     */
    fun updateCallProximityWakeLock(context: Context, speakerOn: Boolean) {
        synchronized(proxLockMonitor) {
            val shouldHold = !speakerOn && !hasExternalHeadsetConnected(context)
            if (shouldHold) {
                if (callProximityWakeLock?.isHeld == true) return
                runBestEffort {
                    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return@runBestEffort
                    if (pm.isWakeLockLevelSupported(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK)) {
                        val wl = pm.newWakeLock(
                            PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK,
                            "localtools:call_prox"
                        )
                        wl.setReferenceCounted(false)
                        wl.acquire(2L * 60L * 60L * 1000L) // bounded 2h max safety cap
                        callProximityWakeLock = wl
                    }
                }
            } else {
                releaseCallProximityWakeLockLocked()
            }
        }
    }

    fun releaseCallProximityWakeLock() {
        synchronized(proxLockMonitor) {
            releaseCallProximityWakeLockLocked()
        }
    }

    private fun releaseCallProximityWakeLockLocked() {
        val wl = callProximityWakeLock ?: return
        callProximityWakeLock = null
        runBestEffort {
            if (wl.isHeld) {
                wl.release(PowerManager.RELEASE_FLAG_WAIT_FOR_NO_PROXIMITY)
            }
        }
    }

    fun setSpeakerphone(context: Context, enabled: Boolean) {
        runBestEffort {
            val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return
            am.mode = AudioManager.MODE_IN_COMMUNICATION
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val available = am.availableCommunicationDevices
                val chosen = if (enabled) {
                    available.firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
                } else {
                    // O1 FIX: Priority order BLE Headset -> BT SCO -> USB Headset -> Wired -> Earpiece!
                    val priority = listOf(
                        AudioDeviceInfo.TYPE_BLE_HEADSET,
                        AudioDeviceInfo.TYPE_BLUETOOTH_SCO,
                        AudioDeviceInfo.TYPE_USB_HEADSET,
                        AudioDeviceInfo.TYPE_WIRED_HEADSET,
                        AudioDeviceInfo.TYPE_BUILTIN_EARPIECE,
                    )
                    priority.firstNotNullOfOrNull { t -> available.firstOrNull { it.type == t } }
                }
                if (chosen != null) {
                    am.setCommunicationDevice(chosen)
                } else if (!enabled) {
                    am.clearCommunicationDevice()
                }
            } else {
                @Suppress("DEPRECATION")
                if (!enabled && hasExternalHeadsetConnected(context) && am.isBluetoothScoAvailableOffCall) {
                    am.isSpeakerphoneOn = false
                    am.startBluetoothSco()
                    am.isBluetoothScoOn = true
                } else {
                    am.isBluetoothScoOn = false
                    am.stopBluetoothSco()
                    am.isSpeakerphoneOn = enabled
                }
            }
            updateCallProximityWakeLock(context, enabled)
        }
    }

    fun resetAudioRouting(context: Context, token: AudioFocusRequest? = null) {
        releaseCallProximityWakeLock()
        abandonVoiceFocus(context, token)
        val hasNewerFocus = synchronized(focusLock) { activeFocusRequest != null }
        if (token != null && hasNewerFocus) return
        runBestEffort {
            val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                am.clearCommunicationDevice()
            } else {
                @Suppress("DEPRECATION")
                runBestEffort {
                    am.isBluetoothScoOn = false
                    am.stopBluetoothSco()
                }
                @Suppress("DEPRECATION")
                am.isSpeakerphoneOn = false
            }
            am.mode = AudioManager.MODE_NORMAL
        }
    }

    @SuppressLint("MissingPermission")
    fun captureVoiceNotePcm(
        scope: CoroutineScope,
        maxSeconds: Int = 60,
        onComplete: (ShortArray) -> Unit,
    ): VoiceCaptureHandle {
        val running = AtomicBoolean(true)
        val cancelled = AtomicBoolean(false)
        val minBuf = AudioRecord.getMinBufferSize(
            SAMPLE_RATE_HZ,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(CBR_FRAME_SAMPLES * 2)

        val job = scope.launch(Dispatchers.IO) {
            val recorder = runCatching {
                AudioRecord(
                    MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                    SAMPLE_RATE_HZ,
                    AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT,
                    minBuf
                )
            }.getOrNull()

            if (recorder == null || recorder.state != AudioRecord.STATE_INITIALIZED) {
                runBestEffort { recorder?.release() }
                withContext(Dispatchers.Main + NonCancellable) { onComplete(ShortArray(0)) }
                return@launch
            }

            // Primitive chunked ShortArray accumulator (ZERO boxed java.lang.Short heap allocations!)
            val chunks = ArrayList<ShortArray>()
            var totalSamples = 0
            val maxSamples = SAMPLE_RATE_HZ * maxSeconds
            try {
                recorder.startRecording()
                while (isActive && running.get() && !cancelled.get() && totalSamples < maxSamples) {
                    val buf = ShortArray(1600)
                    val n = recorder.read(buf, 0, buf.size)
                    if (n > 0) {
                        val trimmed = if (n == buf.size) buf else buf.copyOf(n).also { buf.fill(0) }
                        chunks.add(trimmed)
                        totalSamples += n
                    } else {
                        buf.fill(0)
                        if (n < 0) break
                    }
                }
            } finally {
                runBestEffort { recorder.stop() }
                runBestEffort { recorder.release() }
                if (cancelled.get()) {
                    chunks.forEach { it.fill(0) }
                    chunks.clear()
                } else {
                    val out = ShortArray(totalSamples)
                    var pos = 0
                    for (c in chunks) {
                        System.arraycopy(c, 0, out, pos, c.size)
                        pos += c.size
                        c.fill(0)
                    }
                    chunks.clear()
                    withContext(Dispatchers.Main + NonCancellable) { onComplete(out) }
                }
            }
        }
        return VoiceCaptureHandle(
            onFinish = { running.set(false) },
            onCancel = {
                cancelled.set(true)
                running.set(false)
                job.cancel()
            }
        )
    }

    @SuppressLint("MissingPermission")
    fun startLiveMixnetCbrLoop(
        scope: CoroutineScope,
        callIdHex: String,
        onRemoteCallEnded: (() -> Unit)? = null,
        isMutedProvider: () -> Boolean,
    ) {
        stopLiveMixnetCbrLoop()
        val remoteEndedSignaled = java.util.concurrent.atomic.AtomicBoolean(false)
        fun signalRemoteCallEnded() {
            if (remoteEndedSignaled.compareAndSet(false, true)) {
                onRemoteCallEnded?.invoke()
            }
        }
        val minRecBuf = AudioRecord.getMinBufferSize(
            SAMPLE_RATE_HZ,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(CBR_FRAME_SAMPLES * 2)

        recordJob = scope.launch(Dispatchers.IO) {
            val recorder = runCatching {
                AudioRecord(
                    MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                    SAMPLE_RATE_HZ,
                    AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT,
                    minRecBuf
                )
            }.getOrNull()

            val recInitialized = recorder != null && recorder.state == AudioRecord.STATE_INITIALIZED
            if (!recInitialized) {
                runBestEffort { recorder?.release() }
                // Still emit CBR comfort/silence frames over mixnet even on headless/mic-less devices!
                while (isActive) {
                    val resp = withContext(ShadowDispatchers.VoiceMediaIo) {
                        ShadowCoreBridge.sendCbrVoiceFrame(callIdHex, null)
                    }
                    if (resp.optString("status") == "error") {
                        signalRemoteCallEnded()
                        break
                    }
                    delay(400L)
                }
                return@launch
            }

            val rec = recorder
            val aec = if (AcousticEchoCanceler.isAvailable()) {
                runCatching {
                    AcousticEchoCanceler.create(rec.audioSessionId)?.apply { enabled = true }
                }.getOrNull()
            } else null

            val frame = ShortArray(CBR_FRAME_SAMPLES)
            try {
                rec.startRecording()
                while (isActive) {
                    var offset = 0
                    while (offset < CBR_FRAME_SAMPLES && isActive) {
                        val n = rec.read(frame, offset, CBR_FRAME_SAMPLES - offset)
                        if (n > 0) offset += n else break
                    }
                    val resp = withContext(ShadowDispatchers.VoiceMediaIo) {
                        if (isMutedProvider()) {
                            ShadowCoreBridge.sendCbrVoiceFrame(callIdHex, null)
                        } else {
                            ShadowCoreBridge.sendCbrVoiceFrame(callIdHex, frame)
                        }
                    }
                    frame.fill(0)
                    if (resp.optString("status") == "error") {
                        signalRemoteCallEnded()
                        break
                    }
                }
            } finally {
                runBestEffort { aec?.release() }
                runBestEffort { rec.stop() }
                runBestEffort { rec.release() }
                frame.fill(0)
            }
        }

        val minPlayBuf = AudioTrack.getMinBufferSize(
            SAMPLE_RATE_HZ,
            AudioFormat.CHANNEL_OUT_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(CBR_FRAME_SAMPLES * 2)

        playoutJob = scope.launch(Dispatchers.IO) {
            val track = buildSpeechAudioTrack(SAMPLE_RATE_HZ, minPlayBuf, AudioAttributes.USAGE_VOICE_COMMUNICATION)
                ?: return@launch

            try {
                track.play()
                while (isActive) {
                    val res = withContext(ShadowDispatchers.VoiceMediaIo) {
                        ShadowCoreBridge.pollCbrVoicePlayoutChecked(callIdHex)
                    }
                    if (res.callEnded) {
                        signalRemoteCallEnded()
                        break
                    }
                    val pcm = res.pcm
                    if (pcm != null && pcm.isNotEmpty()) {
                        track.write(pcm, 0, pcm.size)
                        pcm.fill(0)
                    } else {
                        delay(200L)
                    }
                }
            } finally {
                runBestEffort { track.stop() }
                runBestEffort { track.release() }
            }
        }
    }

    fun stopLiveMixnetCbrLoop() {
        recordJob?.cancel()
        playoutJob?.cancel()
        recordJob = null
        playoutJob = null
        releaseCallProximityWakeLock()
    }

    fun startGroupPttPlayoutLoop(
        scope: CoroutineScope,
        groupIdHex: String,
    ) {
        stopGroupPttPlayoutLoop()
        val minPlayBuf = AudioTrack.getMinBufferSize(
            SAMPLE_RATE_HZ,
            AudioFormat.CHANNEL_OUT_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(CBR_FRAME_SAMPLES * 2)

        groupPttPlayoutJob = scope.launch(Dispatchers.IO) {
            val track = buildSpeechAudioTrack(SAMPLE_RATE_HZ, minPlayBuf, AudioAttributes.USAGE_VOICE_COMMUNICATION)
                ?: return@launch
            try {
                track.play()
                while (isActive) {
                    val frames = withContext(ShadowDispatchers.VoiceMediaIo) {
                        ShadowCoreBridge.pollGroupPttFrames(groupIdHex)
                    }
                    if (frames.isNotEmpty()) {
                        for ((_, pcm) in frames) {
                            if (pcm.isNotEmpty()) {
                                track.write(pcm, 0, pcm.size)
                                pcm.fill(0)
                            }
                        }
                    } else {
                        delay(200L)
                    }
                }
            } finally {
                runBestEffort { track.stop() }
                runBestEffort { track.release() }
            }
        }
    }

    fun stopGroupPttPlayoutLoop() {
        groupPttPlayoutJob?.cancel()
        groupPttPlayoutJob = null
    }

    /**
     * Play a decrypted voice note PCM buffer at `1.0x`, `1.5x`, or `2.0x` using native
     * `PlaybackParams.setSpeed` with automatic Proximity-Sensor earpiece switching,
     * AudioFocus lifecycle, live speed updates (`speedProvider`), and PCM buffer zeroing!
     */
    fun playVoiceNotePcm(
        scope: CoroutineScope,
        pcmSamples: ShortArray,
        speedMultiplier: Float = 1.0f,
        onProgress: (Float) -> Unit,
        onCompleted: () -> Unit,
        context: Context? = null,
        speedProvider: (() -> Float)? = null,
    ): () -> Unit {
        val job = scope.launch(Dispatchers.IO) {
            val workingCopy = pcmSamples.copyOf()
            var sensorMgr: SensorManager? = null
            var proxListener: SensorEventListener? = null
            var earpieceActive = false
            var focusToken: AudioFocusRequest? = null
            if (context != null) {
                focusToken = requestVoiceFocus(context, isCall = false)
                setSpeakerphone(context, enabled = true)
                runBestEffort {
                    val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
                    val prox = sm?.getDefaultSensor(Sensor.TYPE_PROXIMITY)
                    if (sm != null && prox != null) {
                        val listener = object : SensorEventListener {
                            override fun onSensorChanged(event: SensorEvent?) {
                                val dist = event?.values?.firstOrNull() ?: return
                                val near = dist < prox.maximumRange.coerceAtMost(5.0f)
                                if (near != earpieceActive) {
                                    earpieceActive = near
                                    setSpeakerphone(context, enabled = !near)
                                }
                            }
                            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
                        }
                        sm.registerListener(listener, prox, SensorManager.SENSOR_DELAY_NORMAL)
                        sensorMgr = sm
                        proxListener = listener
                    }
                }
            }
            val minBuf = AudioTrack.getMinBufferSize(
                SAMPLE_RATE_HZ,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(3200)
            // Use USAGE_VOICE_COMMUNICATION so Android 12+ earpiece proximity routing is genuinely enforced!
            val track = buildSpeechAudioTrack(
                SAMPLE_RATE_HZ,
                minBuf,
                AudioAttributes.USAGE_VOICE_COMMUNICATION
            )

            if (track == null || workingCopy.isEmpty()) {
                workingCopy.fill(0)
                proxListener?.let { l -> runBestEffort { sensorMgr?.unregisterListener(l) } }
                context?.let { resetAudioRouting(it, focusToken) }
                withContext(Dispatchers.Main + NonCancellable) { onCompleted() }
                return@launch
            }
            try {
                var lastAppliedSpeed = (speedProvider?.invoke() ?: speedMultiplier).coerceIn(0.75f, 2.0f)
                runBestEffort {
                    track.playbackParams = PlaybackParams().setSpeed(lastAppliedSpeed).setPitch(1.0f)
                }
                track.play()
                val chunk = 1600
                var offset = 0
                while (isActive && offset < workingCopy.size) {
                    val desiredSpeed = (speedProvider?.invoke() ?: speedMultiplier).coerceIn(0.75f, 2.0f)
                    if (kotlin.math.abs(desiredSpeed - lastAppliedSpeed) > 0.01f) {
                        lastAppliedSpeed = desiredSpeed
                        runBestEffort {
                            track.playbackParams = PlaybackParams().setSpeed(lastAppliedSpeed).setPitch(1.0f)
                        }
                    }
                    val count = (workingCopy.size - offset).coerceAtMost(chunk)
                    track.write(workingCopy, offset, count)
                    offset += count
                    val progress = offset.toFloat() / workingCopy.size.toFloat()
                    withContext(Dispatchers.Main) { onProgress(progress) }
                }
            } finally {
                workingCopy.fill(0)
                runBestEffort { track.stop() }
                runBestEffort { track.release() }
                proxListener?.let { l -> runBestEffort { sensorMgr?.unregisterListener(l) } }
                context?.let { resetAudioRouting(it, focusToken) }
                withContext(Dispatchers.Main + NonCancellable) { onCompleted() }
            }
        }
        return { job.cancel() }
    }

    private fun buildSpeechAudioTrack(sampleRate: Int, minBuf: Int, usage: Int): AudioTrack? =
        runCatching {
            val t = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(usage)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setSampleRate(sampleRate)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .build()
                )
                .setBufferSizeInBytes(minBuf)
                .build()
            if (t.state == AudioTrack.STATE_INITIALIZED) t else {
                t.release()
                null
            }
        }.getOrNull()
}
