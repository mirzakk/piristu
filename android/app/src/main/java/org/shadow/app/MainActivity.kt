package org.shadow.app

import android.app.Activity
import android.content.ComponentCallbacks2
import android.content.Intent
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import org.shadow.app.hardware.AudioCbrEngine
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.ShadowAppRoot
import java.util.function.Consumer

open class MainActivity : ComponentActivity() {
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
        VaultSessionManager.registerActiveActivity(this)
        ShadowDebugTrace.lifecycle("MainActivity", "onCreate", "savedState=${savedInstanceState != null}")
        enableEdgeToEdge()

        // HARDENING 1: Block screenshots, screen recording, Recents thumbnails, and non-system overlays!
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runBestEffort { window.setHideOverlayWindows(true) }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            runBestEffort { setRecentsScreenshotEnabled(false) }
        }
        // HARDENING 2: Reject obscured/tapjacked overlay touch events + ContentCapture/Autofill exclusion!
        DeviceSecurityShield.applyAntiTapjacking(window.decorView.rootView)
        DeviceSecurityShield.registerCellularDowngradeMonitor(this)

        nfcAdapter = runCatching { NfcAdapter.getDefaultAdapter(this) }.getOrNull()
        SecureMediaAndNfcManager.extractShadowUriWithTrust(intent)?.let { (uri, isNfc) ->
            pendingNfcUri.value = uri
            pendingNfcHardwareVerified.value = isNfc
        }

        setContent {
            val curtainActive by VaultSessionManager.privacyCurtainActive.collectAsState()
            val isUnlocked by VaultSessionManager.unlockedState.collectAsState()
            val hceBroadcast by VaultSessionManager.hceBroadcastMode.collectAsState()
            // Fix Android NFC HCE vs ReaderMode hardware deadlock:
            // When user activates NFC HCE Broadcast (Sender mode), disable polling-only ReaderMode
            // so Android enables HCE Listen Mode for ShadowHcePairingService!
            LaunchedEffect(hceBroadcast) {
                syncNfcMode(hceBroadcast)
            }
            Box(Modifier.fillMaxSize()) {
                ShadowAppRoot(
                    pendingNfcUri = pendingNfcUri.value,
                    pendingNfcHardwareVerified = pendingNfcHardwareVerified.value,
                    onConsumeNfcUri = {
                        pendingNfcUri.value = null
                        pendingNfcHardwareVerified.value = false
                    }
                )
                if (curtainActive && isUnlocked) {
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
                runBestEffort { registerScreenCaptureCallback(mainExecutor, cb) }
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            screenRecordingConsumer?.let { consumer ->
                runBestEffort {
                    val initialState = windowManager.addScreenRecordingCallback(mainExecutor, consumer)
                    consumer.accept(initialState)
                }
            }
        }
    }

    private fun syncNfcMode(hceBroadcast: Boolean) {
        runBestEffort {
            val adapter = nfcAdapter ?: return@runBestEffort
            if (!adapter.isEnabled) return@runBestEffort
            if (hceBroadcast) {
                // Disable polling-only ReaderMode so Android enables HCE card emulation (listen mode)
                adapter.disableReaderMode(this)
            } else {
                // Unified ReaderMode handles both ISO-DEP (HCE) and NDEF tags
                SecureMediaAndNfcManager.enableHceReaderMode(this, adapter) { uri ->
                    runOnUiThread {
                        pendingNfcUri.value = uri
                        pendingNfcHardwareVerified.value = true
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        VaultSessionManager.registerActiveActivity(this)
        ShadowDebugTrace.lifecycle("MainActivity", "onResume", "unlocked=${VaultSessionManager.isUnlocked()} picker=${VaultSessionManager.isSystemPickerActive()}")
        VaultSessionManager.setAppInForeground(true)
        VaultSessionManager.setPrivacyCurtain(false)
        VaultSessionManager.markSystemPickerFinished()
        DeviceSecurityShield.registerCellularDowngradeMonitor(this)
        // Anti-Snatch v2 lifecycle: register ONLY in foreground (`onResume`) -> 0% background battery drain!
        if (DeviceSecurityShield.isSnatchLockEnabled(this)) {
            DeviceSecurityShield.registerSnatchLockSensor(this)
        }
        syncNfcMode(VaultSessionManager.hceBroadcastMode.value)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        ShadowDebugTrace.lifecycle("MainActivity", "onWindowFocusChanged", "hasFocus=$hasFocus picker=${VaultSessionManager.isSystemPickerActive()}")
        if (!hasFocus && !VaultSessionManager.isSystemPickerActive()) {
            VaultSessionManager.setPrivacyCurtain(true)
        } else if (hasFocus) {
            VaultSessionManager.setPrivacyCurtain(false)
        }
    }

    override fun onUserLeaveHint() {
        super.onUserLeaveHint()
        ShadowDebugTrace.lifecycle("MainActivity", "onUserLeaveHint", "picker=${VaultSessionManager.isSystemPickerActive()} call=${VaultSessionManager.isInActiveVoiceCall()}")
        if (!VaultSessionManager.isSystemPickerActive()) {
            VaultSessionManager.setPrivacyCurtain(true)
        }
    }

    override fun onPause() {
        ShadowDebugTrace.lifecycle("MainActivity", "onPause", "picker=${VaultSessionManager.isSystemPickerActive()} changingCfg=$isChangingConfigurations")
        VaultSessionManager.setAppInForeground(false)
        // Unregister 50 Hz Anti-Snatch sensors immediately on pause -> 0% background drain!
        DeviceSecurityShield.unregisterSnatchLockSensor(this)
        if (!VaultSessionManager.isSystemPickerActive()) {
            VaultSessionManager.setPrivacyCurtain(true)
        }
        runBestEffort {
            nfcAdapter?.disableReaderMode(this)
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
            // K5 FIX: Arm background locked spooler consistently so TRIM_MEMORY_UI_HIDDEN never kills spooler!
            val armSpooler = VaultSessionManager.shouldArmSpoolerOnLock(this)
            VaultSessionManager.lockAndZeroizeImmediately(this, armBackgroundSpooler = armSpooler)
        }
    }

    override fun onStop() {
        super.onStop()
        ShadowDebugTrace.lifecycle(
            "MainActivity",
            "onStop",
            "changingCfg=$isChangingConfigurations picker=${VaultSessionManager.isSystemPickerActive()} call=${VaultSessionManager.isInActiveVoiceCall()} unlocked=${VaultSessionManager.isUnlocked()}"
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            (screenCaptureCallback as? Activity.ScreenCaptureCallback)?.let { cb ->
                runBestEffort { unregisterScreenCaptureCallback(cb) }
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            screenRecordingConsumer?.let { consumer ->
                runBestEffort { windowManager.removeScreenRecordingCallback(consumer) }
            }
        }
        val inCall = VaultSessionManager.isInActiveVoiceCall()
        val lockInCalls = VaultSessionManager.isLockOnScreenOffDuringCallsEnabled(this)
        if (isChangingConfigurations ||
            VaultSessionManager.isSystemPickerActive() ||
            (inCall && !lockInCalls)
        ) {
            return
        }
        AudioCbrEngine.stopLiveMixnetCbrLoop()
        AudioCbrEngine.stopGroupPttPlayoutLoop()
        val armSpooler = VaultSessionManager.shouldArmSpoolerOnLock(this)
        VaultSessionManager.lockAndZeroizeImmediately(this, armBackgroundSpooler = armSpooler)
        AppCamouflageManager.flushPendingAliasDisable(this)
    }

    override fun onDestroy() {
        DeviceSecurityShield.unregisterCellularDowngradeMonitor(this)
        DeviceSecurityShield.unregisterSnatchLockSensor(this)
        super.onDestroy()
    }
}
