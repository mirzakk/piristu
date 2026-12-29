package org.shadow.app

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.HardwareKeystore
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.VaultSessionManager

class ShadowApplication : Application() {
    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                ShadowDebugTrace.lifecycle("ShadowApplication", "ACTION_SCREEN_OFF", "inCall=${VaultSessionManager.isInActiveVoiceCall()}")
                // PRT-15 FIX: Exempt active encrypted voice calls from screen-off lock!
                if (VaultSessionManager.isInActiveVoiceCall()) return
                VaultSessionManager.lockAndZeroizeImmediately(this@ShadowApplication)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        // LIVE-BUG-15 FIX: Isolated sandbox processes (IsolatedCdrService) are forbidden by
        // Android ActivityManagerService from calling registerReceiver() and must hold ZERO
        // Keystore / vault / receiver hooks!
        if (android.os.Process.isIsolated()) {
            return
        }
        // MIS-05 FIX: Bind Android StrongBox key destructor synchronously into Rust panic/dead-man handler!
        ShadowCoreBridge.registerHardwareKeyDestructor(
            Runnable {
                HardwareKeystore.destroyHardwareKeyAndPepper(applicationContext)
            }
        )
        ContextCompat.registerReceiver(
            this,
            screenOffReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        // Cellebrite / GrayKey locked-USB physical cable defense (honors user setting dynamically!)
        DeviceSecurityShield.registerUsbExtractionShield(this)
    }
}
