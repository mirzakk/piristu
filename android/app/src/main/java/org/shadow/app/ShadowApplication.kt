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
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.security.VaultSessionManager

open class ShadowApplication : Application() {
    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                val inCall = VaultSessionManager.isInActiveVoiceCall()
                val lockInCalls = VaultSessionManager.isLockOnScreenOffDuringCallsEnabled(this@ShadowApplication)
                ShadowDebugTrace.lifecycle("ShadowApplication", "ACTION_SCREEN_OFF", "inCall=$inCall lockInCalls=$lockInCalls")
                // PRT-15 + Phase 4: Exempt active encrypted voice calls UNLESS user enabled strict "Lock on Screen-Off During Calls"!
                if (inCall && !lockInCalls) return
                // K5 FIX: Arm background locked spooler consistently on SCREEN_OFF so messages still arrive while screen is off!
                val armSpooler = VaultSessionManager.shouldArmSpoolerOnLock(this@ShadowApplication)
                VaultSessionManager.lockAndZeroizeImmediately(
                    this@ShadowApplication,
                    armBackgroundSpooler = armSpooler,
                )
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        // LIVE-BUG-15 FIX: Isolated sandbox processes (IsolatedCdrService / MediaSanitizerService)
        // are forbidden by Android ActivityManagerService from calling registerReceiver() and must
        // hold ZERO Keystore / vault / receiver hooks!
        if (android.os.Process.isIsolated()) {
            return
        }
        // Y6 FIX: Migrate any legacy plaintext security flags into Keystore AES-256-GCM encrypted `k0` immediately!
        org.shadow.app.security.EncryptedShieldPrefs.migrateLegacyPlaintextNow(this)
        // Phase 1 Chameleon: Bind neutral container filename & compact initial slab size BEFORE any vault open/init!
        ShadowCoreBridge.configureStealthStorage(
            containerFilename = StealthStorageConfig.containerFileName,
            slabMib = StealthStorageConfig.defaultSlabMib,
        )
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
