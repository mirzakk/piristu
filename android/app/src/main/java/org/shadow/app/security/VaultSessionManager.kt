package org.shadow.app.security

import android.content.Context
import android.os.Build
import android.os.SystemClock
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.hardware.ShadowHcePairingService
import org.shadow.app.service.MixnetForegroundService
import java.io.File
import java.io.RandomAccessFile
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Dedicated off-main-thread single-lane dispatcher for ALL Rust JNI / Argon2id / Vault I/O calls.
 * Prevents Android UI ANRs while serializing stateful vault mutations cleanly!
 */
object ShadowDispatchers {
    val CryptoIo: CoroutineDispatcher = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "shadow-crypto-io").apply { isDaemon = true }
    }.asCoroutineDispatcher()
}

/**
 * Coordinates Android lifecycle events with immediate Rust native memory zeroization,
 * system picker guard, active voice call exemption, split-daemon locked spooler,
 * HCE pairing clearing, clipboard wiping, AND complete forensic file + StrongBox + SharedPreferences
 * destruction on Emergency Panic Wipe (`SHADOW-Ω APEX` Phase 1)!
 */
object VaultSessionManager {
    @Volatile
    private var unlocked: Boolean = false

    @Volatile
    private var activeVoiceCall: Boolean = false

    @Volatile
    private var lockedSpoolerArmed: Boolean = false

    @Volatile
    private var appInForeground: Boolean = false

    private val systemPickerActive = AtomicBoolean(false)

    @Volatile
    private var lastInteractionMs: Long = SystemClock.elapsedRealtime()

    private val _lockEvents = MutableStateFlow(0)
    val lockEvents: StateFlow<Int> = _lockEvents.asStateFlow()

    private val _contactPairedEvents = MutableStateFlow(0)
    val contactPairedEvents: StateFlow<Int> = _contactPairedEvents.asStateFlow()

    private val _privacyCurtainActive = MutableStateFlow(false)
    val privacyCurtainActive: StateFlow<Boolean> = _privacyCurtainActive.asStateFlow()

    private val panicExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "shadow-panic-wipe").apply {
            isDaemon = true
            priority = Thread.MAX_PRIORITY
        }
    }

    fun notifyNewContactPaired() {
        _contactPairedEvents.value = _contactPairedEvents.value + 1
    }

    fun setPrivacyCurtain(active: Boolean) {
        _privacyCurtainActive.value = active
    }

    fun isUnlocked(): Boolean = unlocked
    fun isInActiveVoiceCall(): Boolean = activeVoiceCall
    fun isLockedSpoolerArmed(): Boolean = lockedSpoolerArmed
    fun isAppInForeground(): Boolean = appInForeground

    fun setAppInForeground(foreground: Boolean) {
        appInForeground = foreground
        if (foreground) {
            _privacyCurtainActive.value = false
            recordUserInteraction()
        } else {
            ShadowHcePairingService.clearPairingUri()
        }
    }

    fun setActiveVoiceCall(active: Boolean) {
        activeVoiceCall = active
        if (active) recordUserInteraction()
    }

    fun markUnlocked() {
        unlocked = true
        lockedSpoolerArmed = false
        lastInteractionMs = SystemClock.elapsedRealtime()
    }

    fun recordUserInteraction() {
        lastInteractionMs = SystemClock.elapsedRealtime()
    }

    fun idleDurationSecs(): Long =
        ((SystemClock.elapsedRealtime() - lastInteractionMs).coerceAtLeast(0L)) / 1000L

    fun markSystemPickerLaunched() {
        systemPickerActive.set(true)
    }

    fun markSystemPickerFinished() {
        systemPickerActive.set(false)
        recordUserInteraction()
    }

    fun isSystemPickerActive(): Boolean = systemPickerActive.get()

    fun lockAndZeroizeImmediately(context: Context? = null, armBackgroundSpooler: Boolean = false) {
        ShadowHcePairingService.clearPairingUri()
        if (armBackgroundSpooler && unlocked) {
            val r = ShadowCoreBridge.armLockedSpooler()
            lockedSpoolerArmed = (r.optString("status") == "ok")
        } else {
            lockedSpoolerArmed = false
        }
        unlocked = false
        activeVoiceCall = false
        ShadowCoreBridge.lockAndZeroizeNative()
        if (context != null) {
            ClipboardGuard.clearNow(context)
            if (!lockedSpoolerArmed) {
                MixnetForegroundService.stop(context)
            }
        }
        _lockEvents.value = _lockEvents.value + 1
    }

    /**
     * Non-blocking Emergency Panic Wipe entrypoint safe to invoke from BroadcastReceivers / UI / USB trap:
     * immediately drops session flags and executes Rust lock-free shred + StrongBox delete + complete
     * forensic sweep (`blob_cache_0.bin`, `spool.enc`, `shadow_airgap_export.shdw.b64`, `SharedPreferences`,
     * `cacheDir`, `ClipboardGuard`) on a dedicated MAX_PRIORITY thread (zero ANR!).
     */
    fun triggerEmergencyPanicWipeAsync(context: Context) {
        val appCtx = context.applicationContext
        val wasUnlocked = unlocked
        unlocked = false
        activeVoiceCall = false
        lockedSpoolerArmed = false
        ShadowHcePairingService.clearPairingUri()
        ClipboardGuard.clearNow(appCtx)
        _lockEvents.value = _lockEvents.value + 1
        panicExecutor.execute {
            executePanicWipeSync(appCtx, wasUnlocked)
        }
    }

    fun triggerEmergencyPanicWipe(context: Context? = null) {
        val wasUnlocked = unlocked
        unlocked = false
        activeVoiceCall = false
        lockedSpoolerArmed = false
        ShadowHcePairingService.clearPairingUri()
        if (context != null) {
            ClipboardGuard.clearNow(context)
            executePanicWipeSync(context.applicationContext, wasUnlocked)
        } else if (wasUnlocked) {
            ShadowCoreBridge.emergencyPanicWipeNative()
        }
        _lockEvents.value = _lockEvents.value + 1
    }

    private fun shredAndDeleteFile(file: File) {
        if (!file.exists() || !file.isFile) return
        runCatching {
            val len = file.length().coerceIn(64L, 4 * 1024 * 1024L).toInt()
            val rnd = ByteArray(len.coerceAtMost(64 * 1024))
            val sr = SecureRandom()
            RandomAccessFile(file, "rws").use { raf ->
                var rem = len
                raf.seek(0)
                while (rem > 0) {
                    val chunk = rem.coerceAtMost(rnd.size)
                    sr.nextBytes(rnd)
                    raf.write(rnd, 0, chunk)
                    rem -= chunk
                }
                raf.fd.sync()
            }
            rnd.fill(0)
        }
        runCatching { file.delete() }
    }

    private fun executePanicWipeSync(context: Context, wasUnlocked: Boolean) {
        val vaultDirFile = File(context.filesDir, "shadow_forensic_vault")
        val vaultDir = vaultDirFile.absolutePath
        if (wasUnlocked) {
            ShadowCoreBridge.emergencyPanicWipeNative()
        } else {
            ShadowCoreBridge.triggerLockedPanicWipe(vaultDir)
        }
        MixnetForegroundService.stop(context)
        HardwareKeystore.destroyHardwareKeyAndPepper(context)
        AppCamouflageManager.wipeCamouflagePrefsOnPanic(context)
        DeviceSecurityShield.wipeShieldPrefsOnPanic(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            runCatching { context.deleteSharedPreferences("shadow_shield_prefs") }
            runCatching { context.deleteSharedPreferences("shadow_camouflage_prefs") }
        }
        // Forensic cleanup of ALL residual files in filesDir & cacheDir (including Air-Gap exports & spool!)
        runCatching {
            shredAndDeleteFile(File(vaultDirFile, "blob_cache_0.bin"))
            shredAndDeleteFile(File(vaultDirFile, "spool.enc"))
            shredAndDeleteFile(File(context.filesDir, "spool.enc"))
            shredAndDeleteFile(File(context.filesDir, "shadow_airgap_export.shdw.b64"))
            shredAndDeleteFile(File(context.cacheDir, "shadow_airgap_export.shdw.b64"))
            vaultDirFile.listFiles()?.forEach { shredAndDeleteFile(it) }
            vaultDirFile.deleteRecursively()
            context.cacheDir.listFiles()?.forEach { f ->
                if (f.isFile) shredAndDeleteFile(f) else f.deleteRecursively()
            }
            context.filesDir.listFiles()?.forEach { f ->
                if (f.name.endsWith(".shdw") || f.name.endsWith(".b64") || f.name.endsWith(".enc") || f.name.endsWith(".tmp")) {
                    shredAndDeleteFile(f)
                }
            }
        }
    }
}
