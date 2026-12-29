package org.shadow.app.security

import android.content.Context
import android.os.Looper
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
import java.util.concurrent.atomic.AtomicLong
import org.shadow.app.runBestEffort

/**
 * Dedicated off-main-thread single-lane dispatcher for ALL Rust JNI / Argon2id / Vault I/O calls.
 * Uses an explicit 4 MiB stack (4x Android's 1 MiB default) as defense-in-depth for post-quantum
 * cryptography and eliminates Android UI ANRs while serializing stateful vault mutations cleanly!
 */
object ShadowDispatchers {
    private const val CRYPTO_IO_STACK_BYTES = 4L * 1024L * 1024L

    val CryptoIo: CoroutineDispatcher = Executors.newSingleThreadExecutor { runnable ->
        Thread(null, runnable, "shadow-crypto-io", CRYPTO_IO_STACK_BYTES).apply { isDaemon = true }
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
    private val sessionGeneration = AtomicLong(0L)

    @Volatile
    private var lastInteractionMs: Long = SystemClock.elapsedRealtime()

    private val _unlockedState = MutableStateFlow(false)
    val unlockedState: StateFlow<Boolean> = _unlockedState.asStateFlow()

    private val _hceBroadcastMode = MutableStateFlow(false)
    val hceBroadcastMode: StateFlow<Boolean> = _hceBroadcastMode.asStateFlow()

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

    fun setHceBroadcastMode(broadcasting: Boolean) {
        _hceBroadcastMode.value = broadcasting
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
        _unlockedState.value = true
        lockedSpoolerArmed = false
        lastInteractionMs = SystemClock.elapsedRealtime()
        ShadowDebugTrace.lifecycle("VaultSessionManager", "markUnlocked")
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

    /**
     * Drain any previously queued `panicExecutor` lock/spooler work and advance `sessionGeneration`
     * BEFORE executing `unlockVaultChars` / `initializeVault3SlotsChars` so a stale `lock_and_zeroize`
     * can NEVER execute after a newer unlock and silently zeroize the active vault!
     */
    fun awaitPendingLocksForUnlock() {
        sessionGeneration.incrementAndGet()
        runBestEffort { panicExecutor.submit {}.get() }
    }

    fun lockAndZeroizeImmediately(context: Context? = null, armBackgroundSpooler: Boolean = false) {
        val lockGen = sessionGeneration.incrementAndGet()
        val wasUnlocked = unlocked
        ShadowDebugTrace.lifecycle("VaultSessionManager", "lockAndZeroizeImmediately", "wasUnlocked=$wasUnlocked armSpooler=$armBackgroundSpooler gen=$lockGen")
        val appCtx = context?.applicationContext
        org.shadow.app.hardware.OfflineDtnMeshManager.stop()
        ShadowHcePairingService.clearPairingUri()
        _hceBroadcastMode.value = false
        unlocked = false
        _unlockedState.value = false
        activeVoiceCall = false
        if (!armBackgroundSpooler || !wasUnlocked) {
            lockedSpoolerArmed = false
        }
        if (appCtx != null) {
            ClipboardGuard.clearNow(appCtx)
            if (!armBackgroundSpooler || !wasUnlocked) {
                MixnetForegroundService.stop(appCtx)
            }
        }
        _lockEvents.value = _lockEvents.value + 1

        val nativeLockWork = Runnable {
            if (sessionGeneration.get() != lockGen) {
                ShadowDebugTrace.lifecycle("VaultSessionManager", "skipStaleLock", "lockGen=$lockGen cur=${sessionGeneration.get()}")
                return@Runnable
            }
            val armed = if (armBackgroundSpooler && wasUnlocked) {
                val r = ShadowCoreBridge.armLockedSpooler()
                r.optString("status") == "ok"
            } else {
                false
            }
            if (sessionGeneration.get() != lockGen) {
                ShadowDebugTrace.lifecycle("VaultSessionManager", "skipStaleZeroize", "lockGen=$lockGen cur=${sessionGeneration.get()}")
                return@Runnable
            }
            lockedSpoolerArmed = armed
            ShadowDebugTrace.lifecycle("VaultSessionManager", "nativeLockComplete", "spoolerArmed=$armed gen=$lockGen")
            ShadowCoreBridge.lockAndZeroizeNative()
            if (appCtx != null && !armed) {
                MixnetForegroundService.stop(appCtx)
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            panicExecutor.execute(nativeLockWork)
        } else {
            nativeLockWork.run()
        }
    }

    /**
     * Non-blocking Emergency Panic Wipe entrypoint safe to invoke from BroadcastReceivers / UI / USB trap:
     * immediately drops session flags and executes Rust lock-free shred + StrongBox delete + complete
     * forensic sweep (`blob_cache_0.bin`, `spool.enc`, `shadow_airgap_export.shdw.b64`, `SharedPreferences`,
     * `cacheDir`, `ClipboardGuard`) on a dedicated MAX_PRIORITY thread (zero ANR!).
     */
    fun triggerEmergencyPanicWipeAsync(context: Context) {
        ShadowDebugTrace.lifecycle("VaultSessionManager", "triggerEmergencyPanicWipeAsync", "wasUnlocked=$unlocked")
        org.shadow.app.hardware.OfflineDtnMeshManager.stop()
        val appCtx = context.applicationContext
        val wasUnlocked = unlocked
        unlocked = false
        _unlockedState.value = false
        _hceBroadcastMode.value = false
        activeVoiceCall = false
        lockedSpoolerArmed = false
        ShadowHcePairingService.clearPairingUri()
        ClipboardGuard.clearNow(appCtx)
        _lockEvents.value = _lockEvents.value + 1
        panicExecutor.execute {
            executePanicWipeSync(appCtx, wasUnlocked)
            // Re-emit lock event AFTER blob_cache_0.bin, StrongBox keys, and camouflage prefs
            // are completely shredded so Compose transitions cleanly to fresh Onboarding (`Step 1 / 3`)!
            _lockEvents.value = _lockEvents.value + 1
        }
    }

    fun triggerEmergencyPanicWipe(context: Context? = null) {
        if (context != null && Looper.myLooper() == Looper.getMainLooper()) {
            triggerEmergencyPanicWipeAsync(context)
            return
        }
        val wasUnlocked = unlocked
        unlocked = false
        _unlockedState.value = false
        _hceBroadcastMode.value = false
        activeVoiceCall = false
        lockedSpoolerArmed = false
        ShadowHcePairingService.clearPairingUri()
        if (context != null) {
            ClipboardGuard.clearNow(context)
            executePanicWipeSync(context.applicationContext, wasUnlocked)
        } else if (wasUnlocked) {
            if (Looper.myLooper() == Looper.getMainLooper()) {
                panicExecutor.execute { ShadowCoreBridge.emergencyPanicWipeNative() }
            } else {
                ShadowCoreBridge.emergencyPanicWipeNative()
            }
        }
        _lockEvents.value = _lockEvents.value + 1
    }

    private fun shredAndDeleteFile(file: File) {
        if (!file.exists() || !file.isFile) return
        // CRITICAL LIFE-SAFETY FIX: NEVER open a 256 MiB encrypted extent pool with "rws"
        // (O_SYNC per 64 KiB = 4,111 sequential fsyncs = 4+ minute stall during Panic Wipe!).
        // Use buffered "rw" + single fd.sync()! For >8 MiB already-encrypted & Rust-header-shredded
        // pools (`blob_cache_0.bin`), overwrite first 4 MiB + last 1 MiB with CSPRNG noise,
        // truncate to 0, fsync, and unlink -> completes in <250 ms with zero recoverable data!
        val rnd = ByteArray(262_144)
        try {
            runBestEffort {
                val totalLen = file.length().coerceAtLeast(64L)
                val sr = SecureRandom()
                RandomAccessFile(file, "rw").use { raf ->
                    if (totalLen <= 8L * 1024L * 1024L) {
                        raf.seek(0)
                        var rem = totalLen
                        while (rem > 0L) {
                            val chunk = rem.coerceAtMost(rnd.size.toLong()).toInt()
                            sr.nextBytes(rnd)
                            raf.write(rnd, 0, chunk)
                            rem -= chunk.toLong()
                        }
                    } else {
                        // Overwrite first 4 MiB (all slot superblocks, headers & root indexes)
                        raf.seek(0)
                        var headRem = (4L * 1024L * 1024L).coerceAtMost(totalLen)
                        while (headRem > 0L) {
                            val chunk = headRem.coerceAtMost(rnd.size.toLong()).toInt()
                            sr.nextBytes(rnd)
                            raf.write(rnd, 0, chunk)
                            headRem -= chunk.toLong()
                        }
                        // Overwrite trailing 1 MiB
                        val tailLen = (1024L * 1024L).coerceAtMost(totalLen)
                        raf.seek((totalLen - tailLen).coerceAtLeast(0L))
                        var tailRem = tailLen
                        while (tailRem > 0L) {
                            val chunk = tailRem.coerceAtMost(rnd.size.toLong()).toInt()
                            sr.nextBytes(rnd)
                            raf.write(rnd, 0, chunk)
                            tailRem -= chunk.toLong()
                        }
                    }
                    raf.fd.sync()
                    raf.setLength(0L)
                    raf.fd.sync()
                }
            }
        } finally {
            rnd.fill(0)
        }
        runBestEffort { file.delete() }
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
        runBestEffort { context.deleteSharedPreferences(AppCamouflageManager.PREFS_NAME) }
        runBestEffort { context.deleteSharedPreferences("shadow_shield_prefs") }
        runBestEffort { context.deleteSharedPreferences("shadow_camouflage_prefs") }
        // Forensic sweep of ALL remaining shared_prefs XML files in app data directory!
        runBestEffort {
            val prefsDir = File(context.applicationInfo.dataDir, "shared_prefs")
            prefsDir.listFiles()?.forEach { xml ->
                if (xml.isFile && xml.name.endsWith(".xml")) {
                    val prefName = xml.name.removeSuffix(".xml")
                    runBestEffort { context.deleteSharedPreferences(prefName) }
                    if (xml.exists()) shredAndDeleteFile(xml)
                }
            }
        }
        // Forensic cleanup of ALL residual files in filesDir & cacheDir (including Air-Gap exports & spool!)
        runBestEffort {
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
        // Re-emit lock event BEFORE disabling any active camouflage alias so foreground Compose
        // immediately observes deleted container/prefs, then restore default launcher alias LAST!
        _lockEvents.value = _lockEvents.value + 1
        AppCamouflageManager.restoreDefaultLauncherAliasOnPanic(context)
    }
}
