package org.shadow.app.security

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.annotation.SuppressLint
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.hardware.Sensor
import org.shadow.app.BuildConfig
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.display.DisplayManager
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Debug
import android.os.Looper
import android.os.SystemClock
import android.telephony.TelephonyCallback
import android.telephony.TelephonyManager
import android.view.Display
import android.view.View
import android.view.accessibility.AccessibilityManager
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.ui.trEnNow
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.MessageDigest
import java.time.LocalDate
import java.time.temporal.ChronoUnit
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import org.shadow.app.runBestEffort

/**
 * OS-Level Counter-Surveillance & Anti-Extraction Security Shields (`SHADOW-Ω APEX` Phase 1).
 *
 * DEFENSES:
 * 1. **Anti-Overlay / Anti-Tapjacking + ContentCapture/Autofill Exclusion** on root DecorView.
 * 2. **Accessibility Spyware & Screen-Cast / Virtual Display Detection**.
 * 3. **Comprehensive Root / Tamper / Instrumentation Detection**: `su`, `Magisk`, `KernelSU`,
 *    `APatch`, `Zygisk`, SELinux permissive (`/sys/fs/selinux/enforce`), `TracerPid != 0`,
 *    `Debug.isDebuggerConnected()`, Frida `/proc/self/maps` & local `27042` (strictly off main thread!).
 * 4. **Always-Active USB Forensic Extraction Shield** (both when unlocked AND when locked, executing
 *    emergency panic wipe off the main thread on `ShadowDispatchers` with zero ANR!).
 * 5. **Android 14+ Cellular Null-Cipher / IMSI-Catcher / 2G Downgrade Alert** (`TelephonyCallback`).
 * 6. **Optional Accelerometer Snatch-Lock** (sudden grab jerk `> 28 m/s²` locks & zeroizes instantly!).
 */
data class DeviceThreatReport(
    val suspiciousAccessibilityServices: List<String>,
    val externalOrVirtualDisplaysActive: Boolean,
    val usbDataConnectedWhileLocked: Boolean,
    val rootOrTamperDetected: Boolean = false,
    val debuggerOrFridaDetected: Boolean = false,
    val selinuxPermissive: Boolean = false,
    val tracerPidAttached: Boolean = false,
    val elfTextTampered: Boolean = false,
    val cellularDowngradeSuspected: Boolean = false,
    val hardwareKeystoreStatus: HardwareKeystoreStatus? = null,
    val nativeAuditSummary: String = "",
) {
    val hasActiveThreat: Boolean
        get() = suspiciousAccessibilityServices.isNotEmpty() ||
            externalOrVirtualDisplaysActive ||
            rootOrTamperDetected ||
            debuggerOrFridaDetected ||
            selinuxPermissive ||
            tracerPidAttached ||
            elfTextTampered ||
            cellularDowngradeSuspected
}

enum class MvtProbeSeverity {
    PASS,
    WARN,
    FAIL,
    INFO,
}

data class MvtAuditProbe(
    val id: String,
    val title: String,
    val detail: String,
    val severity: MvtProbeSeverity,
)

data class MvtSpywareAuditReport(
    val probes: List<MvtAuditProbe>,
    val overallRiskScore: Int,
    val hasCriticalCompromiseSignal: Boolean,
    val profileIsolation: OsProfileIsolationReport,
    val apkCertSha256Short: String,
    val pkvmSupported: Boolean,
)

enum class CellularMonitorState {
    ACTIVE,
    PERMISSION_REQUIRED,
    UNSUPPORTED,
}

enum class UsbTrapPolicy(val code: String) {
    LOCK_ONLY("lock_only"),
    GRACE_10S_WIPE("grace_10s_wipe"),
    INSTANT_FORENSIC_WIPE("instant_wipe");

    companion object {
        fun fromCode(code: String?): UsbTrapPolicy =
            entries.firstOrNull { it.code.equals(code, ignoreCase = true) } ?: GRACE_10S_WIPE
    }
}

/** Pure data representation of a USB interface for deterministic JVM BadUSB inspection tests. */
data class UsbInterfaceSpec(
    val interfaceClass: Int,
    val interfaceSubclass: Int,
    val interfaceProtocol: Int,
)

/** Pure data representation of an attached USB device for Zero-Auto-Whitelist evaluation. */
data class UsbDeviceProfile(
    val vendorId: Int,
    val productId: Int,
    val serialNumber: String?,
    val interfaces: List<UsbInterfaceSpec>,
)

data class EnrolledFido2UsbRecord(
    val vendorId: Int,
    val productId: Int,
    val serialNumber: String,
)

enum class UsbTrapDecision {
    IGNORE_CHARGE_ONLY,
    ALLOW_RNODE_UNLOCKED_ONLY,
    ALLOW_ENROLLED_FIDO2_GRACE_10S,
    REJECT_BADUSB_COMPOSITE_HOSTILE,
    TRIGGER_HOST_DATA_TRAP,
}

object DeviceSecurityShield {
    private const val KEY_USB_WIPE_LOCKED = "usb_wipe_when_locked"
    private const val KEY_USB_TRAP_MODE = "usb_trap_mode"
    private const val KEY_STRICT_TAMPER = "strict_tamper_enforcement"
    private const val KEY_SNATCH_LOCK = "snatch_lock_enabled"
    private const val KEY_SNATCH_SENSITIVITY = "snatch_sensitivity"
    private const val KEY_TRUSTED_FIDO2_VID = "trusted_fido2_usb_vid"
    private const val KEY_TRUSTED_FIDO2_PID = "trusted_fido2_usb_pid"
    private const val KEY_TRUSTED_FIDO2_SERIAL = "trusted_fido2_usb_serial"

    private const val USB_GRACE_SECONDS = 10

    private val _cellularDowngradeAlert = MutableStateFlow(false)
    val cellularDowngradeAlert: StateFlow<Boolean> = _cellularDowngradeAlert.asStateFlow()

    private val _cellularMonitorState = MutableStateFlow(CellularMonitorState.UNSUPPORTED)
    val cellularMonitorState: StateFlow<CellularMonitorState> = _cellularMonitorState.asStateFlow()

    private val _snatchTelemetry = MutableStateFlow(SnatchLiveTelemetry())
    val snatchTelemetry: StateFlow<SnatchLiveTelemetry> = _snatchTelemetry.asStateFlow()

    private val _usbGraceCountdownSecs = MutableStateFlow<Int?>(null)
    val usbGraceCountdownSecs: StateFlow<Int?> = _usbGraceCountdownSecs.asStateFlow()

    private val snatchCalibrationActive = AtomicBoolean(false)
    private val rnodeUnlockedConnectApproved = AtomicBoolean(false)
    private val usbGraceLock = Any()
    private val usbGraceScheduler = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, if (BuildConfig.IS_CHAMELEON) "io-timer" else "shadow-usb-grace").apply {
            isDaemon = true
        }
    }
    private var activeUsbGraceTask: ScheduledFuture<*>? = null

    private var snatchListener: SensorEventListener? = null
    private var snatchClassifier: SnatchMotionClassifier? = null
    private var activeTelephonyCallback: Any? = null

    fun applyAntiTapjacking(rootView: View) {
        rootView.filterTouchesWhenObscured = true
        rootView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            rootView.importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }
    }

    fun isUsbWipeWhenLockedEnabled(context: Context): Boolean =
        EncryptedShieldPrefs.getBoolean(context, KEY_USB_WIPE_LOCKED, false)

    fun setUsbWipeWhenLockedEnabled(context: Context, enabled: Boolean) {
        EncryptedShieldPrefs.putBoolean(context, KEY_USB_WIPE_LOCKED, enabled)
        if (!enabled) {
            cancelUsbGraceCountdown()
        } else if (EncryptedShieldPrefs.getString(context, KEY_USB_TRAP_MODE, "").isBlank()) {
            // Safe default when enabled: 10-second silent grace window prevents car/laptop accidents!
            EncryptedShieldPrefs.putString(context, KEY_USB_TRAP_MODE, UsbTrapPolicy.GRACE_10S_WIPE.code)
        }
    }

    fun getUsbTrapPolicy(context: Context): UsbTrapPolicy {
        if (!isUsbWipeWhenLockedEnabled(context)) return UsbTrapPolicy.LOCK_ONLY
        val raw = EncryptedShieldPrefs.getString(context, KEY_USB_TRAP_MODE, UsbTrapPolicy.GRACE_10S_WIPE.code)
        return UsbTrapPolicy.fromCode(raw)
    }

    fun setUsbTrapPolicy(context: Context, policy: UsbTrapPolicy) {
        EncryptedShieldPrefs.putString(context, KEY_USB_TRAP_MODE, policy.code)
        EncryptedShieldPrefs.putBoolean(context, KEY_USB_WIPE_LOCKED, policy != UsbTrapPolicy.LOCK_ONLY)
        if (policy == UsbTrapPolicy.LOCK_ONLY) {
            cancelUsbGraceCountdown()
        }
    }

    fun enrollTrustedFido2UsbKey(context: Context, vendorId: Int, productId: Int, serialNumber: String) {
        EncryptedShieldPrefs.putInt(context, KEY_TRUSTED_FIDO2_VID, vendorId)
        EncryptedShieldPrefs.putInt(context, KEY_TRUSTED_FIDO2_PID, productId)
        EncryptedShieldPrefs.putString(context, KEY_TRUSTED_FIDO2_SERIAL, serialNumber.trim())
    }

    fun getEnrolledFido2UsbKey(context: Context): EnrolledFido2UsbRecord? {
        val vid = EncryptedShieldPrefs.getInt(context, KEY_TRUSTED_FIDO2_VID, 0)
        val pid = EncryptedShieldPrefs.getInt(context, KEY_TRUSTED_FIDO2_PID, 0)
        val serial = EncryptedShieldPrefs.getString(context, KEY_TRUSTED_FIDO2_SERIAL, "")
        return if (vid != 0 && pid != 0 && serial.isNotBlank()) {
            EnrolledFido2UsbRecord(vid, pid, serial)
        } else null
    }

    fun clearEnrolledFido2UsbKey(context: Context) {
        EncryptedShieldPrefs.remove(context, KEY_TRUSTED_FIDO2_VID)
        EncryptedShieldPrefs.remove(context, KEY_TRUSTED_FIDO2_PID)
        EncryptedShieldPrefs.remove(context, KEY_TRUSTED_FIDO2_SERIAL)
    }

    /** Explicitly authorize OTG RNode LoRa connection strictly while vault is unlocked (cleared on lock). */
    fun setRNodeUnlockedConnectApproved(approved: Boolean) {
        rnodeUnlockedConnectApproved.set(approved && VaultSessionManager.isUnlocked())
    }

    fun isStrictTamperEnforcementEnabled(context: Context): Boolean =
        EncryptedShieldPrefs.getBoolean(context, KEY_STRICT_TAMPER, false)

    fun setStrictTamperEnforcementEnabled(context: Context, enabled: Boolean) {
        EncryptedShieldPrefs.putBoolean(context, KEY_STRICT_TAMPER, enabled)
    }

    fun getSnatchSensitivity(context: Context): SnatchSensitivity {
        val enabled = EncryptedShieldPrefs.getBoolean(context, KEY_SNATCH_LOCK, false)
        if (!enabled) return SnatchSensitivity.OFF
        val raw = EncryptedShieldPrefs.getString(context, KEY_SNATCH_SENSITIVITY, SnatchSensitivity.SMART_SNATCH.code)
        val parsed = SnatchSensitivity.fromCode(raw)
        return if (parsed == SnatchSensitivity.OFF) SnatchSensitivity.SMART_SNATCH else parsed
    }

    fun setSnatchSensitivity(context: Context, sensitivity: SnatchSensitivity) {
        EncryptedShieldPrefs.putString(context, KEY_SNATCH_SENSITIVITY, sensitivity.code)
        EncryptedShieldPrefs.putBoolean(context, KEY_SNATCH_LOCK, sensitivity != SnatchSensitivity.OFF)
        snatchClassifier?.sensitivity = sensitivity
        if (sensitivity != SnatchSensitivity.OFF && VaultSessionManager.isAppInForeground()) {
            registerSnatchLockSensor(context)
        } else if (sensitivity == SnatchSensitivity.OFF && !snatchCalibrationActive.get()) {
            unregisterSnatchLockSensor(context)
        }
    }

    fun isSnatchLockEnabled(context: Context): Boolean =
        getSnatchSensitivity(context) != SnatchSensitivity.OFF

    fun setSnatchLockEnabled(context: Context, enabled: Boolean) {
        setSnatchSensitivity(
            context,
            if (enabled) SnatchSensitivity.SMART_SNATCH else SnatchSensitivity.OFF
        )
    }

    fun isSnatchSensorAvailable(context: Context): Boolean {
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return false
        return sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) != null ||
            sm.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION) != null
    }

    fun hasHardwareGyroscope(context: Context): Boolean {
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return false
        return sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE) != null
    }

    /** Enable/disable live non-locking calibration test mode inside Settings! */
    fun setSnatchCalibrationMode(context: Context, active: Boolean) {
        snatchCalibrationActive.set(active)
        if (active) {
            registerSnatchLockSensor(context, forceForCalibration = true)
        } else if (!isSnatchLockEnabled(context) || !VaultSessionManager.isAppInForeground()) {
            unregisterSnatchLockSensor(context)
        }
    }

    fun wipeShieldPrefsOnPanic(context: Context) {
        cancelUsbGraceCountdown()
        rnodeUnlockedConnectApproved.set(false)
        EncryptedShieldPrefs.clearCacheAndWipe(context)
    }

    private fun isEmulatorBuild(): Boolean =
        Build.FINGERPRINT.contains("generic") ||
            Build.FINGERPRINT.contains("emulator") ||
            Build.MODEL.contains("Emulator") ||
            Build.MODEL.contains("Android SDK built for")

    /**
     * NEVER allow `build.prop` / `resetprop` spoofing to disable Root or SELinux checks in Release builds!
     * Emulator exemption is compiled/permitted strictly in `BuildConfig.DEBUG` builds only.
     */
    private fun allowEmulatorBypass(): Boolean = BuildConfig.DEBUG && isEmulatorBuild()

    /**
     * Strict Accessibility allowlist: only trust packages genuinely residing on the read-only system
     * image (`FLAG_SYSTEM`, not sideloaded/user-installed!) with exact Android OS package names.
     * Rejects third-party spoofing such as `"android.evil.spyware"` or user-installed `"com.android.fake"`.
     */
    internal fun isTrustedSystemAccessibilityService(pkg: String, appFlags: Int): Boolean {
        val isSystemImg = (appFlags and ApplicationInfo.FLAG_SYSTEM) != 0
        if (!isSystemImg) return false
        return pkg == "android" || pkg.startsWith("com.android.")
    }

    private fun checkRootSignals(): Boolean {
        if (allowEmulatorBypass()) return false
        val rootPaths = arrayOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/system/app/Superuser.apk",
            "/sbin/.magisk",
            "/data/adb/magisk",
            "/data/adb/ksu",
            "/data/adb/ksud",
            "/data/adb/ap",
            "/data/adb/apd",
            "/data/adb/modules",
        )
        if (rootPaths.any { File(it).exists() }) return true
        val zygiskInMaps = runCatching {
            File("/proc/self/maps").useLines { lines ->
                lines.any { line ->
                    line.contains("zygisk", ignoreCase = true) ||
                        line.contains("lsposed", ignoreCase = true) ||
                        line.contains("magisk", ignoreCase = true)
                }
            }
        }.getOrDefault(false)
        if (zygiskInMaps) return true
        return Build.TAGS?.contains("test-keys") == true
    }

    private fun checkSelinuxPermissive(): Boolean {
        if (allowEmulatorBypass()) return false
        return runCatching {
            val enforce = File("/sys/fs/selinux/enforce")
            enforce.exists() && enforce.canRead() && enforce.readText().trim() == "0"
        }.getOrDefault(false)
    }

    private fun checkTracerPidAttached(): Boolean = runCatching {
        File("/proc/self/status").useLines { lines ->
            val tracer = lines.firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter("TracerPid:")
                ?.trim()
                ?.toIntOrNull()
                ?: 0
            tracer != 0
        }
    }.getOrDefault(false)

    private fun checkDebuggerOrFrida(): Boolean {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return true
        val fridaInMaps = runCatching {
            File("/proc/self/maps").useLines { lines ->
                lines.any { line ->
                    line.contains("frida", ignoreCase = true) ||
                        line.contains("gadget", ignoreCase = true) ||
                        line.contains("gum-js-loop", ignoreCase = true) ||
                        line.contains("linjector", ignoreCase = true)
                }
            }
        }.getOrDefault(false)
        if (fridaInMaps) return true

        // O4 FIX: Inspect process thread names for Frida Gum instrumentation without false-positive bare "gmain"!
        // Only flag "gmain" when cross-corroborated with "gdbus" or Frida maps/port signals!
        var hasGmain = false
        var hasGdbus = false
        val fridaThread = runCatching {
            File("/proc/self/task").listFiles()?.any { tidDir ->
                val statusFile = File(tidDir, "status")
                statusFile.exists() && statusFile.useLines { lines ->
                    val nameLine = lines.firstOrNull { it.startsWith("Name:") } ?: ""
                    if (nameLine.contains("gmain", ignoreCase = true)) hasGmain = true
                    if (nameLine.contains("gdbus", ignoreCase = true)) hasGdbus = true
                    nameLine.contains("gum-js-loop", ignoreCase = true) ||
                        nameLine.contains("pool-frida", ignoreCase = true) ||
                        nameLine.contains("linjector", ignoreCase = true) ||
                        nameLine.contains("frida", ignoreCase = true)
                }
            } == true
        }.getOrDefault(false)
        if (fridaThread || (hasGmain && hasGdbus)) return true

        // Scan /proc/net/unix for Frida abstract/named sockets (detects custom -l ports too!)
        val fridaUnixSocket = runCatching {
            val unixFile = File("/proc/net/unix")
            unixFile.exists() && unixFile.canRead() && unixFile.useLines { lines ->
                lines.any { line ->
                    line.contains("frida", ignoreCase = true) ||
                        line.contains("linjector", ignoreCase = true)
                }
            }
        }.getOrDefault(false)
        if (fridaUnixSocket) return true

        // Network probe runs strictly off the Android Main Thread (avoids NetworkOnMainThreadException)
        if (Looper.myLooper() == Looper.getMainLooper()) return false
        return runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress("127.0.0.1", 27042), 30)
                true
            }
        }.getOrDefault(false)
    }

    /** Coroutine-safe full threat inspection executing all I/O & Frida port checks on `Dispatchers.IO`! */
    suspend fun inspectDeviceThreatsAsync(context: Context): DeviceThreatReport =
        withContext(Dispatchers.IO) { inspectDeviceThreats(context) }

    fun inspectDeviceThreats(context: Context): DeviceThreatReport {
        val suspiciousA11y = mutableListOf<String>()
        runBestEffort {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            val enabled = am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                ?: emptyList()
            for (svc in enabled) {
                val svcInfo = svc.resolveInfo?.serviceInfo ?: continue
                val pkg = svcInfo.packageName ?: continue
                val flags = svcInfo.applicationInfo?.flags ?: 0
                if (!isTrustedSystemAccessibilityService(pkg, flags)) {
                    suspiciousA11y.add(pkg)
                }
            }
        }

        val virtualDisplayActive = runCatching {
            val dm = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            val displays = dm?.displays ?: emptyArray()
            displays.any { d ->
                d.displayId != Display.DEFAULT_DISPLAY && d.state != Display.STATE_OFF
            }
        }.getOrDefault(false)

        val hwStatus = runCatching { HardwareKeystore.inspectHardwareSecurityStatus() }.getOrNull()
        val nativeAudit = runCatching { ShadowCoreBridge.runNativeIntegrityAuditJson() }.getOrNull()
        val nativeTracer = (nativeAudit?.optInt("tracer_pid", 0) ?: 0) != 0 ||
            nativeAudit?.optBoolean("tracer_attached", false) == true
        val nativeHooks = nativeAudit?.optBoolean("suspicious_maps_found", false) == true ||
            nativeAudit?.optBoolean("injected_library_found", false) == true
        val nativeSelinux = !allowEmulatorBypass() && nativeAudit?.optBoolean("selinux_permissive", false) == true
        val elfTampered = nativeAudit?.optBoolean("code_segment_tampered", false) == true
        val elfVerified = nativeAudit?.optBoolean("code_segment_verified", false) == true
        val elfBytes = nativeAudit?.optInt("code_segment_bytes", 0) ?: 0
        val directSyscall = nativeAudit?.optBoolean("direct_syscalls_used", false) == true

        return DeviceThreatReport(
            suspiciousAccessibilityServices = suspiciousA11y,
            externalOrVirtualDisplaysActive = virtualDisplayActive,
            usbDataConnectedWhileLocked = false,
            rootOrTamperDetected = checkRootSignals(),
            debuggerOrFridaDetected = checkDebuggerOrFrida() || nativeHooks,
            selinuxPermissive = checkSelinuxPermissive() || nativeSelinux,
            tracerPidAttached = checkTracerPidAttached() || nativeTracer,
            elfTextTampered = elfTampered,
            cellularDowngradeSuspected = _cellularDowngradeAlert.value,
            hardwareKeystoreStatus = hwStatus,
            nativeAuditSummary = "syscall=$directSyscall · ELF.text=${if (elfVerified) "${elfBytes / 1024}KB✓" else "N/A"}",
        )
    }

    /**
     * Phase 5 — MVT-Style Local Spyware & Compromise Self-Audit HUD (Universal Android 9–16, Zero Root):
     * Inspects 10 local compromise/hardening indicators honestly (including an explicit disclaimer that
     * zero-click EL1 kernel exploits like Pegasus/Graphite require 2-Device Air-Gapped Optical Courier).
     */
    suspend fun runMvtSpywareSelfAuditAsync(context: Context): MvtSpywareAuditReport =
        withContext(Dispatchers.IO) {
            val threat = inspectDeviceThreats(context)
            val profileIso = PrivateSpaceShield.inspect(context)
            val probes = ArrayList<MvtAuditProbe>()
            var riskScore = 0

            // 1. Direct-Syscall Rust Native Anti-Tamper (svc #0 / syscall)
            val nativeClean = !threat.tracerPidAttached && !threat.debuggerOrFridaDetected && !threat.elfTextTampered
            if (!nativeClean) riskScore += 40
            probes.add(
                MvtAuditProbe(
                    id = "native_syscall",
                    title = trEnNow("Doğrudan Syscall & ELF .text Bütünlüğü", "Direct-Syscall & ELF .text Integrity"),
                    detail = if (nativeClean) {
                        trEnNow("TracerPid=0 · Frida/Zygisk/Hook=0 · ${threat.nativeAuditSummary.ifBlank { "ELF OK" }}", "TracerPid=0 · Frida/Zygisk/Hooks=0 · ${threat.nativeAuditSummary.ifBlank { "ELF OK" }}")
                    } else {
                        trEnNow("KRİTİK: Süreç enjeksiyonu, TracerPid veya ELF .text değişikliği tespit edildi!", "CRITICAL: Process injection, TracerPid, or ELF .text modification detected!")
                    },
                    severity = if (nativeClean) MvtProbeSeverity.PASS else MvtProbeSeverity.FAIL,
                )
            )

            // 2. Hardware Keystore / StrongBox & Verified Boot RootOfTrust
            val hw = threat.hardwareKeystoreStatus
            val hwSev = when {
                hw == null -> MvtProbeSeverity.WARN
                hw.securityLevel == HardwareSecurityLevel.STRONGBOX_HSM && hw.verifiedBootLocked -> MvtProbeSeverity.PASS
                hw.securityLevel == HardwareSecurityLevel.TRUSTED_EXECUTION_ENV -> MvtProbeSeverity.PASS
                else -> {
                    riskScore += 15
                    MvtProbeSeverity.WARN
                }
            }
            probes.add(
                MvtAuditProbe(
                    id = "hardware_rot",
                    title = trEnNow("Donanım Güvenliği (StrongBox / Verified Boot)", "Hardware Security (StrongBox / Verified Boot)"),
                    detail = if (hw != null) {
                        "Level=${hw.securityLevel.name} · Attestation=${hw.attestationVerified} · BootLocked=${hw.verifiedBootLocked}"
                    } else {
                        trEnNow("Donanım telemetrisi okunamadı", "Hardware status unavailable")
                    },
                    severity = hwSev,
                )
            )

            // 3. Root / SELinux Enforcing
            val rootClean = !threat.rootOrTamperDetected && !threat.selinuxPermissive
            if (!rootClean) riskScore += 35
            probes.add(
                MvtAuditProbe(
                    id = "root_selinux",
                    title = trEnNow("Root / Magisk / KernelSU & SELinux", "Root / Magisk / KernelSU & SELinux"),
                    detail = if (rootClean) {
                        trEnNow("Root ikilisi yok · SELinux Enforcing", "No root binaries · SELinux Enforcing")
                    } else {
                        trEnNow("UYARI: Root izleri veya SELinux Permissive tespit edildi!", "WARNING: Root traces or SELinux Permissive detected!")
                    },
                    severity = if (rootClean) MvtProbeSeverity.PASS else MvtProbeSeverity.FAIL,
                )
            )

            // 4. Android Security Patch Level Age (> 60 days = stale zero-click exposure warning)
            val patchStr = Build.VERSION.SECURITY_PATCH ?: "unknown"
            val patchDaysOld = runCatching {
                val patchDate = LocalDate.parse(patchStr)
                ChronoUnit.DAYS.between(patchDate, LocalDate.now())
            }.getOrNull()
            val patchStale = patchDaysOld != null && patchDaysOld > 60L
            if (patchStale) riskScore += 15
            probes.add(
                MvtAuditProbe(
                    id = "security_patch",
                    title = trEnNow("Android Güvenlik Yaması Yaşı", "Android Security Patch Age"),
                    detail = if (patchDaysOld != null) {
                        trEnNow("Yama: $patchStr ($patchDaysOld gün önce)", "Patch: $patchStr ($patchDaysOld days old)")
                    } else {
                        "Patch: $patchStr"
                    },
                    severity = if (patchStale) MvtProbeSeverity.WARN else MvtProbeSeverity.PASS,
                )
            )

            // 5. User-Installed CA Certificates (MITM Spyware Proxy Indicator!)
            val userCaCount = runCatching {
                val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
                var count = 0
                val aliases = ks.aliases()
                while (aliases.hasMoreElements()) {
                    if (aliases.nextElement().startsWith("user:")) count++
                }
                count
            }.getOrDefault(0)
            if (userCaCount > 0) riskScore += 20
            probes.add(
                MvtAuditProbe(
                    id = "user_ca",
                    title = trEnNow("Kullanıcı CA Sertifikaları (MITM Denetimi)", "User-Installed CA Certificates (MITM Check)"),
                    detail = if (userCaCount == 0) {
                        trEnNow("0 kullanıcı CA sertifikası — temiz", "0 user CA certificates — clean")
                    } else {
                        trEnNow("$userCaCount adet kullanıcı CA sertifikası yüklü (TLS gözetleme riski!)", "$userCaCount user CA cert(s) installed (TLS interception risk!)")
                    },
                    severity = if (userCaCount == 0) MvtProbeSeverity.PASS else MvtProbeSeverity.WARN,
                )
            )

            // 6. Active Device Administrator Packages
            val adminPkgs = runCatching {
                val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
                dpm?.activeAdmins?.map { it.packageName }.orEmpty()
            }.getOrDefault(emptyList())
            if (adminPkgs.isNotEmpty()) riskScore += 10
            probes.add(
                MvtAuditProbe(
                    id = "device_admins",
                    title = trEnNow("Aktif Cihaz Yöneticileri (MDM / Admin)", "Active Device Administrators (MDM / Admin)"),
                    detail = if (adminPkgs.isEmpty()) {
                        trEnNow("0 aktif cihaz yöneticisi", "0 active device admins")
                    } else {
                        adminPkgs.joinToString(", ")
                    },
                    severity = if (adminPkgs.isEmpty()) MvtProbeSeverity.PASS else MvtProbeSeverity.WARN,
                )
            )

            // 7. Suspicious Non-System Accessibility Services & Virtual Display Screen-Cast
            val a11yClean = threat.suspiciousAccessibilityServices.isEmpty() && !threat.externalOrVirtualDisplaysActive
            if (!a11yClean) riskScore += 25
            probes.add(
                MvtAuditProbe(
                    id = "a11y_display",
                    title = trEnNow("Erişilebilirlik & Ekran Yansıtma Koruması", "Accessibility & Screen-Capture Watch"),
                    detail = if (a11yClean) {
                        trEnNow("0 üçüncü parti erişilebilirlik · 0 harici/sanal ekran", "0 third-party accessibility · 0 external/virtual displays")
                    } else {
                        "A11y=${threat.suspiciousAccessibilityServices.joinToString()} · VirtualDisplay=${threat.externalOrVirtualDisplaysActive}"
                    },
                    severity = if (a11yClean) MvtProbeSeverity.PASS else MvtProbeSeverity.FAIL,
                )
            )

            // 8. Active VPN or HTTP Proxy Inspection
            val vpnActive = runCatching {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }.getOrDefault(false)
            val httpProxy = System.getProperty("http.proxyHost").orEmpty()
            probes.add(
                MvtAuditProbe(
                    id = "vpn_proxy",
                    title = trEnNow("Aktif VPN / HTTP Proxy Durumu", "Active VPN / HTTP Proxy Inspection"),
                    detail = buildString {
                        append(if (vpnActive) "VPN=ON" else "VPN=OFF")
                        if (httpProxy.isNotBlank()) append(" · Proxy=$httpProxy")
                    },
                    severity = if (httpProxy.isNotBlank()) MvtProbeSeverity.WARN else MvtProbeSeverity.INFO,
                )
            )

            // 9. OS Hardware Profile Isolation (Private Space API 35–36 / Work Profile API 28–34)
            probes.add(
                MvtAuditProbe(
                    id = "os_profile",
                    title = trEnNow("İşletim Sistemi Profil İzolasyonu", "OS Hardware Profile Isolation"),
                    detail = profileIso.label,
                    severity = if (profileIso.isHardwareProfileIsolated) MvtProbeSeverity.PASS else MvtProbeSeverity.INFO,
                )
            )

            // 10. Read-Only pKVM / AVF Hardware Probe & APK Signing Certificate SHA-256 Self-Check
            val pkvmSupported = runCatching {
                (Build.VERSION.SDK_INT >= 34 && context.packageManager.hasSystemFeature("android.software.virtualization_framework")) ||
                    File("/dev/kvm").exists()
            }.getOrDefault(false)
            val certSha256 = runCatching {
                val pm = context.packageManager
                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                }
                val sigs = pkgInfo.signingInfo?.apkContentsSigners
                val bytes = sigs?.firstOrNull()?.toByteArray()
                if (bytes != null) {
                    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
                    digest.joinToString("") { "%02x".format(it) }.take(20)
                } else "unknown"
            }.getOrDefault("unknown")
            probes.add(
                MvtAuditProbe(
                    id = "pkvm_apk_sig",
                    title = trEnNow("pKVM/AVF Donanım & APK İmza Özeti", "pKVM/AVF Capability & APK Cert SHA-256"),
                    detail = "pKVM/AVF=${if (pkvmSupported) "PRESENT" else "N/A"} · APK SHA-256=$certSha256…",
                    severity = MvtProbeSeverity.INFO,
                )
            )

            MvtSpywareAuditReport(
                probes = probes,
                overallRiskScore = riskScore.coerceIn(0, 100),
                hasCriticalCompromiseSignal = !nativeClean || !rootClean || !a11yClean,
                profileIsolation = profileIso,
                apkCertSha256Short = certSha256,
                pkvmSupported = pkvmSupported,
            )
        }

    /**
     * Y7 FIX — Honest Cellular 2G / IMSI-Catcher Downgrade Monitor (API 28–36):
     * Explicitly checks `READ_BASIC_PHONE_STATE` (API 33+) or `READ_PHONE_STATE` (API 28–32)
     * and exposes honest `CellularMonitorState { ACTIVE, PERMISSION_REQUIRED, UNSUPPORTED }`.
     */
    fun hasCellularMonitorPermission(context: Context): Boolean {
        val perm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Manifest.permission.READ_BASIC_PHONE_STATE
        } else {
            Manifest.permission.READ_PHONE_STATE
        }
        return ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
    }

    @Suppress("DEPRECATION")
    private fun isLegacy2gNetworkType(netType: Int): Boolean =
        netType == TelephonyManager.NETWORK_TYPE_GPRS ||
            netType == TelephonyManager.NETWORK_TYPE_EDGE ||
            netType == TelephonyManager.NETWORK_TYPE_GSM ||
            netType == TelephonyManager.NETWORK_TYPE_CDMA ||
            netType == TelephonyManager.NETWORK_TYPE_1xRTT

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun registerCellularDowngradeMonitor(context: Context) {
        val appCtx = context.applicationContext
        val tm = appCtx.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        if (tm == null) {
            _cellularMonitorState.value = CellularMonitorState.UNSUPPORTED
            return
        }
        if (!hasCellularMonitorPermission(appCtx)) {
            _cellularMonitorState.value = CellularMonitorState.PERMISSION_REQUIRED
            return
        }
        unregisterCellularDowngradeMonitor(appCtx)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val registered = runCatching {
                val cb = object : TelephonyCallback(), TelephonyCallback.DisplayInfoListener {
                    override fun onDisplayInfoChanged(telephonyDisplayInfo: android.telephony.TelephonyDisplayInfo) {
                        _cellularDowngradeAlert.value = isLegacy2gNetworkType(telephonyDisplayInfo.networkType)
                    }
                }
                tm.registerTelephonyCallback(appCtx.mainExecutor, cb)
                activeTelephonyCallback = cb
                true
            }.getOrDefault(false)
            _cellularMonitorState.value =
                if (registered) CellularMonitorState.ACTIVE else CellularMonitorState.PERMISSION_REQUIRED
        } else {
            // Android 9–13 honest snapshot poll via TelephonyManager.dataNetworkType
            val ok = runCatching {
                _cellularDowngradeAlert.value = isLegacy2gNetworkType(tm.dataNetworkType)
                true
            }.getOrDefault(false)
            _cellularMonitorState.value = if (ok) CellularMonitorState.ACTIVE else CellularMonitorState.UNSUPPORTED
        }
    }

    fun unregisterCellularDowngradeMonitor(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        val cb = activeTelephonyCallback as? TelephonyCallback ?: return
        activeTelephonyCallback = null
        runBestEffort {
            val tm = context.applicationContext.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            tm?.unregisterTelephonyCallback(cb)
        }
    }

    /**
     * Anti-Snatch v2 — 3-Stage Biomechanical Motion Classifier (`SENSOR_DELAY_GAME`, ~50 Hz):
     * Uses `TYPE_ACCELEROMETER` (free-fall + gyroless low-pass fallback), `TYPE_LINEAR_ACCELERATION`,
     * and `TYPE_GYROSCOPE`. Registered ONLY in foreground (`onResume`) and unregistered in `onPause`
     * (0% background battery drain). Exempts active voice calls and supports non-locking Calibration Test mode!
     */
    fun registerSnatchLockSensor(context: Context, forceForCalibration: Boolean = false) {
        if (snatchListener != null) return
        val sensitivity = if (forceForCalibration) {
            getSnatchSensitivity(context).let { if (it == SnatchSensitivity.OFF) SnatchSensitivity.SMART_SNATCH else it }
        } else {
            getSnatchSensitivity(context)
        }
        if (sensitivity == SnatchSensitivity.OFF) return

        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return
        val accelSensor = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        val linearSensor = sm.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION)
        val gyroSensor = sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE)
        if (accelSensor == null && linearSensor == null) return

        val useLinearFallback = linearSensor == null
        val classifier = SnatchMotionClassifier(
            sensitivity = sensitivity,
            hasGyroscope = gyroSensor != null,
        )
        snatchClassifier = classifier
        val appCtx = context.applicationContext

        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                val calibrating = snatchCalibrationActive.get()
                if (!calibrating && !VaultSessionManager.isUnlocked()) return
                // Active voice call exemption: lifting phone to ear or walking during a call must NEVER drop the call!
                if (!calibrating && VaultSessionManager.isInActiveVoiceCall()) return

                val nowMs = SystemClock.elapsedRealtime()
                val decision = when (event.sensor.type) {
                    Sensor.TYPE_ACCELEROMETER -> classifier.onAccelerometer(
                        x = event.values[0],
                        y = event.values[1],
                        z = event.values[2],
                        nowMs = nowMs,
                        deriveLinearFallback = useLinearFallback,
                    )
                    Sensor.TYPE_LINEAR_ACCELERATION -> classifier.onLinearAcceleration(
                        lx = event.values[0],
                        ly = event.values[1],
                        lz = event.values[2],
                        nowMs = nowMs,
                    )
                    Sensor.TYPE_GYROSCOPE -> {
                        classifier.onGyroscope(
                            wx = event.values[0],
                            wy = event.values[1],
                            wz = event.values[2],
                            nowMs = nowMs,
                        )
                        SnatchDecision.NONE
                    }
                    else -> SnatchDecision.NONE
                }

                if (calibrating || decision != SnatchDecision.NONE) {
                    _snatchTelemetry.value = classifier.snapshotTelemetry()
                }
                if (decision != SnatchDecision.NONE) {
                    ShadowDebugTrace.lifecycle(
                        "AntiSnatchV2",
                        "decision=${decision.name}",
                        "calibrating=$calibrating gyro=${gyroSensor != null}"
                    )
                }
                if (!calibrating && SnatchMotionClassifier.isLockDecision(decision)) {
                    val armSpooler = VaultSessionManager.shouldArmSpoolerOnLock(appCtx)
                    VaultSessionManager.lockAndZeroizeImmediately(appCtx, armBackgroundSpooler = armSpooler)
                }
            }

            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
        }

        if (accelSensor != null) sm.registerListener(listener, accelSensor, SensorManager.SENSOR_DELAY_GAME)
        if (linearSensor != null) sm.registerListener(listener, linearSensor, SensorManager.SENSOR_DELAY_GAME)
        if (gyroSensor != null) sm.registerListener(listener, gyroSensor, SensorManager.SENSOR_DELAY_GAME)
        snatchListener = listener
        _snatchTelemetry.value = classifier.snapshotTelemetry()
    }

    fun unregisterSnatchLockSensor(context: Context) {
        val listener = snatchListener ?: return
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        sm?.unregisterListener(listener)
        snatchListener = null
        snatchClassifier = null
    }

    /**
     * K4 FIX — Zero-Auto-Whitelist BadUSB & Spoofed VID/PID Inspection (Pure Testable Function).
     *
     * Rules:
     * 1. ANY composite interface exposing HID Boot Keyboard/Mouse (`class=3 && (subclass=1 || protocol in 1..2)`),
     *    ADB (`class=255 && subclass=66 && protocol=1`), Mass Storage (`class=8`), or RNDIS/CDC-Ethernet
     *    (`(class=2 && subclass=6) || (class=224 && subclass=1 && protocol=3)`) is IMMEDIATELY rejected as
     *    `REJECT_BADUSB_COMPOSITE_HOSTILE` — even if it spoofs a known YubiKey or CP210x VID/PID!
     * 2. Enrolled FIDO2 USB-C key receives a strict 10s cryptographic CTAP2 unlock grace window ONLY if
     *    it has ZERO hostile composite interfaces AND matches the encrypted `(VID, PID, serial)` record.
     * 3. RNode LoRa OTG devices are NEVER exempted while locked; only allowed while unlocked when the user
     *    explicitly tapped "Connect RNode" AND zero hostile composite interfaces are present.
     */
    internal fun evaluateUsbDeviceAttachment(
        device: UsbDeviceProfile,
        isVaultUnlocked: Boolean,
        enrolledFido2: EnrolledFido2UsbRecord?,
        rnodeApprovedForUnlocked: Boolean,
    ): UsbTrapDecision {
        val hasHostileComposite = device.interfaces.any { iface ->
            val isHidBootKeyboardOrMouse = iface.interfaceClass == UsbConstants.USB_CLASS_HID &&
                (iface.interfaceSubclass == 1 || iface.interfaceProtocol == 1 || iface.interfaceProtocol == 2)
            val isAdbInterface = iface.interfaceClass == UsbConstants.USB_CLASS_VENDOR_SPEC &&
                iface.interfaceSubclass == 0x42 && iface.interfaceProtocol == 0x01
            val isMassStorage = iface.interfaceClass == UsbConstants.USB_CLASS_MASS_STORAGE
            val isNetworkRndisOrEcm =
                (iface.interfaceClass == UsbConstants.USB_CLASS_COMM && iface.interfaceSubclass == 0x06) ||
                    (iface.interfaceClass == UsbConstants.USB_CLASS_WIRELESS_CONTROLLER &&
                        iface.interfaceSubclass == 0x01 && iface.interfaceProtocol == 0x03)
            isHidBootKeyboardOrMouse || isAdbInterface || isMassStorage || isNetworkRndisOrEcm
        }
        if (hasHostileComposite) {
            return UsbTrapDecision.REJECT_BADUSB_COMPOSITE_HOSTILE
        }

        // Enrolled FIDO2 hardware security key (non-boot HID interface 0x03/0/0) -> 10s CTAP2 grace window ONLY!
        val hasPureFidoHid = device.interfaces.any {
            it.interfaceClass == UsbConstants.USB_CLASS_HID && it.interfaceSubclass == 0 && it.interfaceProtocol == 0
        }
        if (enrolledFido2 != null &&
            hasPureFidoHid &&
            device.vendorId == enrolledFido2.vendorId &&
            device.productId == enrolledFido2.productId &&
            !device.serialNumber.isNullOrBlank() &&
            device.serialNumber.trim() == enrolledFido2.serialNumber
        ) {
            return UsbTrapDecision.ALLOW_ENROLLED_FIDO2_GRACE_10S
        }

        // RNode LoRa OTG: NEVER exempted while locked; only when unlocked + explicitly initiated by user!
        val hasSerialLikeInterface = device.interfaces.any {
            it.interfaceClass == UsbConstants.USB_CLASS_CDC_DATA ||
                it.interfaceClass == UsbConstants.USB_CLASS_COMM ||
                it.interfaceClass == UsbConstants.USB_CLASS_VENDOR_SPEC
        }
        if (isVaultUnlocked && rnodeApprovedForUnlocked && hasSerialLikeInterface) {
            return UsbTrapDecision.ALLOW_RNODE_UNLOCKED_ONLY
        }

        return UsbTrapDecision.TRIGGER_HOST_DATA_TRAP
    }

    /** Pure USB_STATE evaluator: distinguishes pure wall/power-bank charging from real USB data host! */
    internal fun isUsbStateDataHost(
        connected: Boolean,
        configured: Boolean,
        adb: Boolean,
        mtp: Boolean,
        ptp: Boolean,
        rndis: Boolean,
        accessory: Boolean,
        hostConnected: Boolean,
    ): Boolean {
        if (!connected) return false
        return configured || adb || mtp || ptp || rndis || accessory || hostConnected
    }

    fun cancelUsbGraceCountdown() = synchronized(usbGraceLock) {
        activeUsbGraceTask?.cancel(false)
        activeUsbGraceTask = null
        _usbGraceCountdownSecs.value = null
    }

    private fun armUsbGraceCountdownLocked(context: Context, reason: String) {
        if (activeUsbGraceTask != null) return
        val appCtx = context.applicationContext
        var remaining = USB_GRACE_SECONDS
        _usbGraceCountdownSecs.value = remaining
        ShadowDebugTrace.lifecycle("UsbTrap", "grace_countdown_armed", "reason=$reason secs=$remaining")
        activeUsbGraceTask = usbGraceScheduler.scheduleWithFixedDelay({
            remaining -= 1
            if (VaultSessionManager.isUnlocked()) {
                cancelUsbGraceCountdown()
                return@scheduleWithFixedDelay
            }
            if (remaining <= 0) {
                cancelUsbGraceCountdown()
                ShadowDebugTrace.lifecycle("UsbTrap", "grace_expired_panic_wipe", "reason=$reason")
                VaultSessionManager.triggerEmergencyPanicWipeAsync(appCtx)
            } else {
                _usbGraceCountdownSecs.value = remaining
            }
        }, 1L, 1L, TimeUnit.SECONDS)
    }

    /** Invoked by `UsbSecurityBootReceiver` (boot/power USB host) AND dynamic `USB_STATE` receiver. */
    fun handleExternalUsbHostSignal(
        context: Context,
        source: String,
        isUsbDataHost: Boolean,
        forceImmediateWipeOnHostile: Boolean = false,
    ) {
        val appCtx = context.applicationContext
        if (!isUsbDataHost) {
            cancelUsbGraceCountdown()
            return
        }
        val policy = getUsbTrapPolicy(appCtx)
        ShadowDebugTrace.lifecycle(
            "UsbTrap",
            "host_signal",
            "source=$source policy=${policy.code} unlocked=${VaultSessionManager.isUnlocked()} hostile=$forceImmediateWipeOnHostile"
        )
        if (VaultSessionManager.isUnlocked()) {
            VaultSessionManager.lockAndZeroizeImmediately(appCtx, armBackgroundSpooler = false)
        }
        when (policy) {
            UsbTrapPolicy.LOCK_ONLY -> Unit
            UsbTrapPolicy.GRACE_10S_WIPE -> {
                if (forceImmediateWipeOnHostile) {
                    VaultSessionManager.triggerEmergencyPanicWipeAsync(appCtx)
                } else {
                    synchronized(usbGraceLock) { armUsbGraceCountdownLocked(appCtx, source) }
                }
            }
            UsbTrapPolicy.INSTANT_FORENSIC_WIPE -> {
                VaultSessionManager.triggerEmergencyPanicWipeAsync(appCtx)
            }
        }
    }

    private fun extractDeviceProfile(device: UsbDevice): UsbDeviceProfile {
        val ifaces = buildList {
            for (i in 0 until device.interfaceCount) {
                val iface = device.getInterface(i)
                add(UsbInterfaceSpec(iface.interfaceClass, iface.interfaceSubclass, iface.interfaceProtocol))
            }
        }
        val serial = runCatching { device.serialNumber }.getOrNull()
        return UsbDeviceProfile(
            vendorId = device.vendorId,
            productId = device.productId,
            serialNumber = serial,
            interfaces = ifaces,
        )
    }

    /**
     * Register the BadUSB-hardened Zero-Auto-Whitelist USB forensic extraction shield!
     */
    fun registerUsbExtractionShield(context: Context): BroadcastReceiver {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                val appCtx = ctx?.applicationContext ?: return
                val action = intent?.action ?: return

                when (action) {
                    UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                        cancelUsbGraceCountdown()
                    }
                    UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                        val usbDev: UsbDevice? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
                        } else {
                            @Suppress("DEPRECATION")
                            intent.getParcelableExtra(UsbManager.EXTRA_DEVICE)
                        }
                        if (usbDev == null) {
                            handleExternalUsbHostSignal(appCtx, "usb_device_null", isUsbDataHost = true)
                            return
                        }
                        val decision = evaluateUsbDeviceAttachment(
                            device = extractDeviceProfile(usbDev),
                            isVaultUnlocked = VaultSessionManager.isUnlocked(),
                            enrolledFido2 = getEnrolledFido2UsbKey(appCtx),
                            rnodeApprovedForUnlocked = rnodeUnlockedConnectApproved.get(),
                        )
                        when (decision) {
                            UsbTrapDecision.ALLOW_RNODE_UNLOCKED_ONLY -> {
                                ShadowDebugTrace.lifecycle("UsbTrap", "rnode_otg_allowed_unlocked")
                            }
                            UsbTrapDecision.ALLOW_ENROLLED_FIDO2_GRACE_10S -> {
                                // Enforce cryptographic CTAP2 unlock within 10s even for enrolled VID/PID/serial!
                                if (!VaultSessionManager.isUnlocked() && getUsbTrapPolicy(appCtx) != UsbTrapPolicy.LOCK_ONLY) {
                                    synchronized(usbGraceLock) {
                                        armUsbGraceCountdownLocked(appCtx, "fido2_ctap2_verify_window")
                                    }
                                }
                            }
                            UsbTrapDecision.REJECT_BADUSB_COMPOSITE_HOSTILE -> {
                                handleExternalUsbHostSignal(
                                    appCtx,
                                    source = "badusb_composite_hostile",
                                    isUsbDataHost = true,
                                    forceImmediateWipeOnHostile = true,
                                )
                            }
                            UsbTrapDecision.TRIGGER_HOST_DATA_TRAP -> {
                                handleExternalUsbHostSignal(appCtx, source = "untrusted_usb_otg", isUsbDataHost = true)
                            }
                            UsbTrapDecision.IGNORE_CHARGE_ONLY -> Unit
                        }
                    }
                    UsbManager.ACTION_USB_ACCESSORY_ATTACHED -> {
                        handleExternalUsbHostSignal(appCtx, source = "usb_accessory", isUsbDataHost = true)
                    }
                    "android.hardware.usb.action.USB_STATE" -> {
                        val connected = intent.getBooleanExtra("connected", false)
                        if (!connected) {
                            cancelUsbGraceCountdown()
                            return
                        }
                        val isDataHost = isUsbStateDataHost(
                            connected = connected,
                            configured = intent.getBooleanExtra("configured", false),
                            adb = intent.getBooleanExtra("adb", false),
                            mtp = intent.getBooleanExtra("mtp", false),
                            ptp = intent.getBooleanExtra("ptp", false),
                            rndis = intent.getBooleanExtra("rndis", false),
                            accessory = intent.getBooleanExtra("accessory", false),
                            hostConnected = intent.getBooleanExtra("host_connected", false),
                        )
                        if (isDataHost) {
                            handleExternalUsbHostSignal(appCtx, source = "usb_state_data_host", isUsbDataHost = true)
                        }
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
            addAction(UsbManager.ACTION_USB_ACCESSORY_ATTACHED)
            addAction("android.hardware.usb.action.USB_STATE")
        }
        runBestEffort {
            ContextCompat.registerReceiver(
                context,
                receiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
        }
        return receiver
    }
}
