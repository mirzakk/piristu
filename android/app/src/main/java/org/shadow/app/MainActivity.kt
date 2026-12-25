package org.shadow.app

import android.app.Activity
import android.app.PendingIntent
import android.content.ComponentCallbacks2
import android.content.Intent
import android.content.IntentFilter
import android.nfc.NfcAdapter
import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import org.shadow.app.hardware.AudioCbrEngine
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.ShadowAppRoot
import java.util.function.Consumer

class MainActivity : ComponentActivity() {
    private val pendingNfcUri = mutableStateOf<String?>(null)
    private val pendingNfcHardwareVerified = mutableStateOf(false)
    private var nfcAdapter: NfcAdapter? = null

    private val screenCaptureCallback: Any? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        Activity.ScreenCaptureCallback {
            VaultSessionManager.lockAndZeroizeImmediately(this)
        }
    } else {
        null
    }

    private val screenRecordingConsumer: Consumer<Int>? =
        if (Build.VERSION.SDK_INT >= 35) {
            Consumer { state ->
                if (state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE && VaultSessionManager.isUnlocked()) {
                    VaultSessionManager.lockAndZeroizeImmediately(this)
                }
            }
        } else {
            null
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        // HARDENING 1: Block screenshots, screen recording, Recents thumbnails, and non-system overlays!
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { window.setHideOverlayWindows(true) }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            runCatching { setRecentsScreenshotEnabled(false) }
        }
        // HARDENING 2: Reject obscured/tapjacked overlay touch events + ContentCapture/Autofill exclusion!
        DeviceSecurityShield.applyAntiTapjacking(window.decorView.rootView)
        DeviceSecurityShield.registerCellularDowngradeMonitor(this)
        if (DeviceSecurityShield.isSnatchLockEnabled(this)) {
            DeviceSecurityShield.registerSnatchLockSensor(this)
        }

        nfcAdapter = runCatching { NfcAdapter.getDefaultAdapter(this) }.getOrNull()
        SecureMediaAndNfcManager.extractShadowUriWithTrust(intent)?.let { (uri, isNfc) ->
            pendingNfcUri.value = uri
            pendingNfcHardwareVerified.value = isNfc
        }

        setContent {
            val curtainActive by VaultSessionManager.privacyCurtainActive.collectAsState()
            Box(Modifier.fillMaxSize()) {
                ShadowAppRoot(
                    pendingNfcUri = pendingNfcUri.value,
                    pendingNfcHardwareVerified = pendingNfcHardwareVerified.value,
                    onConsumeNfcUri = {
                        pendingNfcUri.value = null
                        pendingNfcHardwareVerified.value = false
                    }
                )
                if (curtainActive && VaultSessionManager.isUnlocked()) {
                    // Instant blank privacy curtain on app-switcher / focus loss!
                    Box(Modifier.fillMaxSize().background(Color.Black))
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            (screenCaptureCallback as? Activity.ScreenCaptureCallback)?.let { cb ->
                runCatching { registerScreenCaptureCallback(mainExecutor, cb) }
            }
        }
        if (Build.VERSION.SDK_INT >= 35) {
            screenRecordingConsumer?.let { consumer ->
                runCatching { windowManager.addScreenRecordingCallback(mainExecutor, consumer) }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        VaultSessionManager.setAppInForeground(true)
        VaultSessionManager.setPrivacyCurtain(false)
        VaultSessionManager.markSystemPickerFinished()
        runCatching {
            val adapter = nfcAdapter ?: return@runCatching
            if (adapter.isEnabled) {
                SecureMediaAndNfcManager.enableHceReaderMode(this, adapter) { uri ->
                    runOnUiThread {
                        pendingNfcUri.value = uri
                        pendingNfcHardwareVerified.value = true
                    }
                }
                val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                } else {
                    PendingIntent.FLAG_UPDATE_CURRENT
                }
                val pi = PendingIntent.getActivity(
                    this,
                    0,
                    Intent(this, javaClass).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    flags
                )
                val ndefFilter = IntentFilter(NfcAdapter.ACTION_NDEF_DISCOVERED).apply {
                    addDataScheme("shadow")
                    addDataScheme("shadow-qr")
                }
                adapter.enableForegroundDispatch(this, pi, arrayOf(ndefFilter), null)
            }
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus && !VaultSessionManager.isSystemPickerActive()) {
            VaultSessionManager.setPrivacyCurtain(true)
        } else if (hasFocus) {
            VaultSessionManager.setPrivacyCurtain(false)
        }
    }

    override fun onUserLeaveHint() {
        super.onUserLeaveHint()
        if (!VaultSessionManager.isSystemPickerActive()) {
            VaultSessionManager.setPrivacyCurtain(true)
        }
    }

    override fun onPause() {
        VaultSessionManager.setAppInForeground(false)
        if (!VaultSessionManager.isSystemPickerActive()) {
            VaultSessionManager.setPrivacyCurtain(true)
        }
        runCatching {
            nfcAdapter?.disableReaderMode(this)
            nfcAdapter?.disableForegroundDispatch(this)
        }
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        SecureMediaAndNfcManager.extractShadowUriWithTrust(intent)?.let { (uri, isNfc) ->
            pendingNfcUri.value = uri
            pendingNfcHardwareVerified.value = isNfc
        }
    }

    override fun dispatchTouchEvent(ev: MotionEvent?): Boolean {
        VaultSessionManager.recordUserInteraction()
        return super.dispatchTouchEvent(ev)
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN &&
            !VaultSessionManager.isSystemPickerActive() &&
            !VaultSessionManager.isInActiveVoiceCall() &&
            VaultSessionManager.isUnlocked()
        ) {
            VaultSessionManager.lockAndZeroizeImmediately(this)
        }
    }

    override fun onStop() {
        super.onStop()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            (screenCaptureCallback as? Activity.ScreenCaptureCallback)?.let { cb ->
                runCatching { unregisterScreenCaptureCallback(cb) }
            }
        }
        if (Build.VERSION.SDK_INT >= 35) {
            screenRecordingConsumer?.let { consumer ->
                runCatching { windowManager.removeScreenRecordingCallback(consumer) }
            }
        }
        if (isChangingConfigurations ||
            VaultSessionManager.isSystemPickerActive() ||
            VaultSessionManager.isInActiveVoiceCall()
        ) {
            return
        }
        AudioCbrEngine.stopLiveMixnetCbrLoop()
        AudioCbrEngine.stopGroupPttPlayoutLoop()
        VaultSessionManager.lockAndZeroizeImmediately(this)
    }
}
