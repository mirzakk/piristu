package org.shadow.app.security

import android.app.Activity
import android.content.Context
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import androidx.core.content.edit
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
import java.lang.ref.WeakReference
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.system.exitProcess
import org.shadow.app.runBestEffort

/**
 * 3-Lane Dedicated Off-Main-Thread Dispatchers (`O2` FIX) with explicit 4 MiB stack:
 * - `VaultUiIo` (aliased by `CryptoIo`): Fast local vault reads, unlock/init, message loads (<5 ms).
 * - `VoiceMediaIo`: Real-time CBR voice frames & playout (NEVER blocked by Tor sync or file uploads!).
 * - `NetworkSyncIo`: Slow Tor/I2P/Mixnet polling, contact invites, multi-MB attachments, streaming backups.
 */
object ShadowDispatchers {
    private const val CRYPTO_IO_STACK_BYTES = 4L * 1024L * 1024L

    val VaultUiIo: CoroutineDispatcher = Executors.newSingleThreadExecutor { runnable ->
        val tName = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "worker-ui-io" else "shadow-vault-ui-io"
        Thread(null, runnable, tName, CRYPTO_IO_STACK_BYTES).apply { isDaemon = true }
    }.asCoroutineDispatcher()

    val VoiceMediaIo: CoroutineDispatcher = Executors.newSingleThreadExecutor { runnable ->
        val tName = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "worker-audio-io" else "shadow-voice-media-io"
        Thread(null, runnable, tName, CRYPTO_IO_STACK_BYTES).apply {
            isDaemon = true
            priority = Thread.MAX_PRIORITY - 1
        }
    }.asCoroutineDispatcher()

    val NetworkSyncIo: CoroutineDispatcher = Executors.newFixedThreadPool(2) { runnable ->
        val tName = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "worker-net-io" else "shadow-network-sync-io"
        Thread(null, runnable, tName, CRYPTO_IO_STACK_BYTES).apply { isDaemon = true }
    }.asCoroutineDispatcher()

    /** Backwards-compatible alias routed to `VaultUiIo`. */
    val CryptoIo: CoroutineDispatcher get() = VaultUiIo
}

/**
 * Coordinates Android lifecycle events with immediate Rust native memory zeroization,
 * system picker guard, active voice call exemption, split-daemon locked spooler,
 * HCE pairing clearing, clipboard wiping, AND complete forensic file + StrongBox + SharedPreferences
 * destruction on Emergency Panic Wipe (`SHADOW-Ω APEX` Phase 1)!
 */
object VaultSessionManager {
    private const val KEY_HARD_KILL_ON_LOCK = "hard_kill_on_lock"
    private const val KEY_LOCK_DURING_CALLS = "lock_on_screen_off_calls"

    private val lockTransitionMonitor = Any()

    @Volatile
    private var activeActivityRef: WeakReference<Activity>? = null

    @Volatile
    private var unlocked: Boolean = false

    fun registerActiveActivity(activity: Activity) {
        activeActivityRef = WeakReference(activity)
    }

    /** K5 FIX: Unified spooler arming rule shared across onStop, SCREEN_OFF, TRIM_MEMORY_UI_HIDDEN, and Anti-Snatch. */
    fun shouldArmSpoolerOnLock(context: Context): Boolean =
        AppCamouflageManager.currentMode(context) == CamouflageMode.SHADOW &&
            !isHardKillOnLockEnabled(context)

    /** Phase 4 + Y6 FIX: Zero-Residue Hard-Kill Lock stored strictly in encrypted `k0` prefs. */
    fun isHardKillOnLockEnabled(context: Context): Boolean =
        EncryptedShieldPrefs.getBoolean(context, KEY_HARD_KILL_ON_LOCK, false)

    fun setHardKillOnLockEnabled(context: Context, enabled: Boolean) {
        EncryptedShieldPrefs.putBoolean(context, KEY_HARD_KILL_ON_LOCK, enabled)
    }

    /** Phase 4 + Y6 FIX: Strict Call-Lock Hardening toggle stored strictly in encrypted `k0` prefs. */
    fun isLockOnScreenOffDuringCallsEnabled(context: Context): Boolean =
        EncryptedShieldPrefs.getBoolean(context, KEY_LOCK_DURING_CALLS, false)

    fun setLockOnScreenOffDuringCallsEnabled(context: Context, enabled: Boolean) {
        EncryptedShieldPrefs.putBoolean(context, KEY_LOCK_DURING_CALLS, enabled)
    }

    /**
     * Phase 4: Zero-Residue Hard Process Termination (`ART Heap Wipe`):
     * 1. Synchronously zeroizes Rust `PinnedSecret`s + clipboard + stops foreground services.
     * 2. Calls `finishAndRemoveTask()` on the foreground Activity.
     * 3. Calls `Process.killProcess(myPid())` + `exitProcess(0)` so the Linux kernel immediately
     *    reclaims & zeroes EVERY ART heap `String` page and GPU texture buffer!
     */
    fun hardKillLockNow(context: Context, reason: String = "hard_kill_lock") {
        ShadowDebugTrace.lifecycle("VaultSessionManager", "hardKillLockNow", "reason=$reason pid=${Process.myPid()}")
        val appCtx = context.applicationContext
        org.shadow.app.hardware.OfflineDtnMeshManager.stop()
        org.shadow.app.hardware.RNodeLoraTransport.stopLoraInboundListener()
        ShadowHcePairingService.clearPairingUri()
        _hceBroadcastMode.value = false
        unlocked = false
        _unlockedState.value = false
        activeVoiceCall = false
        lockedSpoolerArmed = false
        ClipboardGuard.clearNow(appCtx)
        MixnetForegroundService.stop(appCtx)
        AppCamouflageManager.flushPendingAliasDisable(appCtx)
        _lockEvents.value = _lockEvents.value + 1

        val act = activeActivityRef?.get()
        runBestEffort { act?.finishAndRemoveTask() }
        panicExecutor.execute {
            runBestEffort { ShadowCoreBridge.lockAndZeroizeNative() }
            runBestEffort { Thread.sleep(45L) }
            Process.killProcess(Process.myPid())
            exitProcess(0)
        }
    }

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

    private val _inboundSyncEvents = MutableStateFlow(0L)
    val inboundSyncEvents: StateFlow<Long> = _inboundSyncEvents.asStateFlow()

    private val _privacyCurtainActive = MutableStateFlow(false)
    val privacyCurtainActive: StateFlow<Boolean> = _privacyCurtainActive.asStateFlow()

    private val panicExecutor = Executors.newSingleThreadExecutor { r ->
        val tName = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "worker-flush" else "shadow-panic-wipe"
        Thread(r, tName).apply {
            isDaemon = true
            priority = Thread.MAX_PRIORITY
        }
    }

    fun notifyNewContactPaired() {
        _contactPairedEvents.value = _contactPairedEvents.value + 1
        _inboundSyncEvents.value = _inboundSyncEvents.value + 1L
    }

    fun notifyInboundSyncUpdated() {
        _inboundSyncEvents.value = _inboundSyncEvents.value + 1L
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
        synchronized(lockTransitionMonitor) {
            unlocked = true
            _unlockedState.value = true
            lockedSpoolerArmed = false
            lastInteractionMs = SystemClock.elapsedRealtime()
        }
        DeviceSecurityShield.cancelUsbGraceCountdown()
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

    fun lockAndZeroizeImmediately(
        context: Context? = null,
        armBackgroundSpooler: Boolean = false,
        forceHardKill: Boolean = false,
    ) {
        val appCtx = context?.applicationContext
        DeviceSecurityShield.setRNodeUnlockedConnectApproved(false)
        val shouldHardKill = appCtx != null &&
            (forceHardKill || (unlocked && !armBackgroundSpooler && isHardKillOnLockEnabled(appCtx)))
        if (shouldHardKill) {
            hardKillLockNow(appCtx, reason = if (forceHardKill) "forced_tamper_hard_kill" else "hard_kill_on_lock")
            return
        }

        // K5 FIX: Synchronize transition so simultaneous SCREEN_OFF + TRIM_MEMORY_UI_HIDDEN + onStop
        // NEVER race with `wasUnlocked=false` to kill an already-armed MixnetForegroundService spooler!
        val (wasUnlocked, lockGen, preserveSpooler) = synchronized(lockTransitionMonitor) {
            val prevUnlocked = unlocked
            if (!prevUnlocked && lockedSpoolerArmed && armBackgroundSpooler) {
                ShadowDebugTrace.lifecycle("VaultSessionManager", "preserveArmedSpooler", "alreadyLocked=true")
                return
            }
            val gen = sessionGeneration.incrementAndGet()
            unlocked = false
            _unlockedState.value = false
            activeVoiceCall = false
            val keepSpooler = (armBackgroundSpooler && prevUnlocked) ||
                (armBackgroundSpooler && lockedSpoolerArmed)
            if (!keepSpooler) {
                lockedSpoolerArmed = false
            }
            Triple(prevUnlocked, gen, keepSpooler)
        }

        ShadowDebugTrace.lifecycle("VaultSessionManager", "lockAndZeroizeImmediately", "wasUnlocked=$wasUnlocked armSpooler=$armBackgroundSpooler preserve=$preserveSpooler gen=$lockGen")
        org.shadow.app.hardware.OfflineDtnMeshManager.stop()
        org.shadow.app.hardware.RNodeLoraTransport.stopLoraInboundListener()
        ShadowHcePairingService.clearPairingUri()
        _hceBroadcastMode.value = false
        if (appCtx != null) {
            ClipboardGuard.clearNow(appCtx)
            if (!preserveSpooler) {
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
                preserveSpooler && lockedSpoolerArmed
            }
            if (sessionGeneration.get() != lockGen) {
                ShadowDebugTrace.lifecycle("VaultSessionManager", "skipStaleZeroize", "lockGen=$lockGen cur=${sessionGeneration.get()}")
                return@Runnable
            }
            synchronized(lockTransitionMonitor) {
                lockedSpoolerArmed = armed
            }
            ShadowDebugTrace.lifecycle("VaultSessionManager", "nativeLockComplete", "spoolerArmed=$armed gen=$lockGen")
            ShadowCoreBridge.lockAndZeroizeNative()
            if (appCtx != null && armed) {
                MixnetForegroundService.startLockedSpooler(appCtx)
            } else if (appCtx != null && !armed) {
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
        org.shadow.app.hardware.RNodeLoraTransport.stopLoraInboundListener()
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
        val vaultDirFile = StealthStorageConfig.vaultDir(context)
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
        runBestEffort { context.deleteSharedPreferences(StealthStorageConfig.shieldPrefsName) }
        runBestEffort { context.deleteSharedPreferences(StealthStorageConfig.fido2PrefsName) }
        if (!org.shadow.app.BuildConfig.IS_CHAMELEON) {
            runBestEffort { context.deleteSharedPreferences("shadow_shield_prefs") }
            runBestEffort { context.deleteSharedPreferences("shadow_camouflage_prefs") }
        }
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
            shredAndDeleteFile(StealthStorageConfig.vaultContainerFile(context))
            shredAndDeleteFile(File(vaultDirFile, "spool.enc"))
            shredAndDeleteFile(File(context.filesDir, "spool.enc"))
            shredAndDeleteFile(File(context.filesDir, StealthStorageConfig.airgapExportFileName))
            shredAndDeleteFile(File(context.cacheDir, StealthStorageConfig.airgapExportFileName))
            vaultDirFile.listFiles()?.forEach { shredAndDeleteFile(it) }
            vaultDirFile.deleteRecursively()
            if (!org.shadow.app.BuildConfig.IS_CHAMELEON) {
                shredAndDeleteFile(File(vaultDirFile, "blob_cache_0.bin"))
                shredAndDeleteFile(File(context.filesDir, "shadow_airgap_export.shdw.b64"))
                shredAndDeleteFile(File(context.cacheDir, "shadow_airgap_export.shdw.b64"))
                val legacyVaultDir = File(context.filesDir, "shadow_forensic_vault")
                if (legacyVaultDir.exists()) {
                    legacyVaultDir.listFiles()?.forEach { shredAndDeleteFile(it) }
                    legacyVaultDir.deleteRecursively()
                }
            }
            context.cacheDir.listFiles()?.forEach { f ->
                if (f.isFile) shredAndDeleteFile(f) else f.deleteRecursively()
            }
            context.filesDir.listFiles()?.forEach { f ->
                if (f.name.endsWith(".shdw") || f.name.endsWith(".b64") || f.name.endsWith(".enc") || f.name.endsWith(".dat") || f.name.endsWith(".tmp")) {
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
