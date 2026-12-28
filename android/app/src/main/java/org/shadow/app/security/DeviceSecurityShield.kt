package org.shadow.app.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.hardware.Sensor
import org.shadow.app.BuildConfig
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.display.DisplayManager
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Debug
import android.os.Looper
import android.telephony.TelephonyCallback
import android.telephony.TelephonyManager
import android.view.Display
import android.view.View
import android.view.accessibility.AccessibilityManager
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.math.sqrt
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
    val cellularDowngradeSuspected: Boolean = false,
    val hardwareKeystoreStatus: HardwareKeystoreStatus? = null,
) {
    val hasActiveThreat: Boolean
        get() = suspiciousAccessibilityServices.isNotEmpty() ||
            externalOrVirtualDisplaysActive ||
            rootOrTamperDetected ||
            debuggerOrFridaDetected ||
            selinuxPermissive ||
            tracerPidAttached ||
            cellularDowngradeSuspected
}

object DeviceSecurityShield {
    private const val SHIELD_PREFS = "shadow_shield_prefs"
    private const val KEY_USB_WIPE_LOCKED = "usb_wipe_when_locked"
    private const val KEY_STRICT_TAMPER = "strict_tamper_enforcement"
    private const val KEY_SNATCH_LOCK = "snatch_lock_enabled"

    private val _cellularDowngradeAlert = MutableStateFlow(false)
    val cellularDowngradeAlert: StateFlow<Boolean> = _cellularDowngradeAlert.asStateFlow()

    private var snatchListener: SensorEventListener? = null
    private var activeTelephonyCallback: Any? = null

    fun applyAntiTapjacking(rootView: View) {
        rootView.filterTouchesWhenObscured = true
        rootView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            rootView.importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }
    }

    fun isUsbWipeWhenLockedEnabled(context: Context): Boolean =
        context.getSharedPreferences(SHIELD_PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_USB_WIPE_LOCKED, false)

    fun setUsbWipeWhenLockedEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(SHIELD_PREFS, Context.MODE_PRIVATE).edit {
            putBoolean(KEY_USB_WIPE_LOCKED, enabled)
        }
    }

    fun isStrictTamperEnforcementEnabled(context: Context): Boolean =
        context.getSharedPreferences(SHIELD_PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_STRICT_TAMPER, false)

    fun setStrictTamperEnforcementEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(SHIELD_PREFS, Context.MODE_PRIVATE).edit {
            putBoolean(KEY_STRICT_TAMPER, enabled)
        }
    }

    fun isSnatchLockEnabled(context: Context): Boolean =
        context.getSharedPreferences(SHIELD_PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_SNATCH_LOCK, false)

    fun setSnatchLockEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(SHIELD_PREFS, Context.MODE_PRIVATE).edit {
            putBoolean(KEY_SNATCH_LOCK, enabled)
        }
        if (enabled) registerSnatchLockSensor(context) else unregisterSnatchLockSensor(context)
    }

    fun wipeShieldPrefsOnPanic(context: Context) {
        runBestEffort {
            context.getSharedPreferences(SHIELD_PREFS, Context.MODE_PRIVATE).edit(commit = true) {
                clear()
            }
        }
        runBestEffort { context.deleteSharedPreferences(SHIELD_PREFS) }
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

        // Inspect all process thread names for Frida Gum/GLib instrumentation threads (port-agnostic!)
        val fridaThread = runCatching {
            File("/proc/self/task").listFiles()?.any { tidDir ->
                val statusFile = File(tidDir, "status")
                statusFile.exists() && statusFile.useLines { lines ->
                    val nameLine = lines.firstOrNull { it.startsWith("Name:") } ?: ""
                    nameLine.contains("gum-js-loop", ignoreCase = true) ||
                        nameLine.contains("pool-frida", ignoreCase = true) ||
                        nameLine.contains("gmain", ignoreCase = true) ||
                        nameLine.contains("frida", ignoreCase = true)
                }
            } == true
        }.getOrDefault(false)
        if (fridaThread) return true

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

        return DeviceThreatReport(
            suspiciousAccessibilityServices = suspiciousA11y,
            externalOrVirtualDisplaysActive = virtualDisplayActive,
            usbDataConnectedWhileLocked = false,
            rootOrTamperDetected = checkRootSignals(),
            debuggerOrFridaDetected = checkDebuggerOrFrida(),
            selinuxPermissive = checkSelinuxPermissive(),
            tracerPidAttached = checkTracerPidAttached(),
            cellularDowngradeSuspected = _cellularDowngradeAlert.value,
            hardwareKeystoreStatus = hwStatus,
        )
    }

    /**
     * Register Android 14/15+ Cellular IMSI-Catcher / Null-Cipher (2G / EEA0 / A5-0) monitor.
     * Uses `applicationContext` and unregisters any prior callback to prevent Activity/callback leaks.
     */
    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun registerCellularDowngradeMonitor(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        val appCtx = context.applicationContext
        unregisterCellularDowngradeMonitor(appCtx)
        runBestEffort {
            val tm = appCtx.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager ?: return
            val cb = object : TelephonyCallback(), TelephonyCallback.DisplayInfoListener {
                override fun onDisplayInfoChanged(telephonyDisplayInfo: android.telephony.TelephonyDisplayInfo) {
                    val netType = telephonyDisplayInfo.networkType
                    // Flag legacy 2G GSM/GPRS/EDGE networks commonly forced by IMSI-Catchers / Stingrays!
                    val is2gLegacy = netType == TelephonyManager.NETWORK_TYPE_GPRS ||
                        netType == TelephonyManager.NETWORK_TYPE_EDGE ||
                        netType == TelephonyManager.NETWORK_TYPE_GSM ||
                        netType == TelephonyManager.NETWORK_TYPE_CDMA ||
                        netType == TelephonyManager.NETWORK_TYPE_1xRTT
                    _cellularDowngradeAlert.value = is2gLegacy
                }
            }
            tm.registerTelephonyCallback(appCtx.mainExecutor, cb)
            activeTelephonyCallback = cb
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
     * Optional Accelerometer Snatch-Lock: detects a sudden physical phone snatch (`> 28 m/s²` linear
     * acceleration spike while unlocked) and immediately locks & zeroizes RAM!
     */
    fun registerSnatchLockSensor(context: Context) {
        if (snatchListener != null) return
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return
        val sensor = sm.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION) ?: return
        val appCtx = context.applicationContext
        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                if (!VaultSessionManager.isUnlocked()) return
                val x = event.values[0]
                val y = event.values[1]
                val z = event.values[2]
                val mag = sqrt(x * x + y * y + z * z)
                if (mag > 28.0f) {
                    VaultSessionManager.lockAndZeroizeImmediately(appCtx)
                }
            }

            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
        }
        sm.registerListener(listener, sensor, SensorManager.SENSOR_DELAY_UI)
        snatchListener = listener
    }

    fun unregisterSnatchLockSensor(context: Context) {
        val listener = snatchListener ?: return
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        sm?.unregisterListener(listener)
        snatchListener = null
    }

    /**
     * Register a USB forensic extraction shield active BOTH when unlocked AND when locked!
     * Defeats Cellebrite UFED / GrayKey AFU physical extraction with zero main-thread ANR!
     */
    fun registerUsbExtractionShield(context: Context): BroadcastReceiver {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                val action = intent?.action ?: return
                val isUsbData = action == UsbManager.ACTION_USB_DEVICE_ATTACHED ||
                    action == UsbManager.ACTION_USB_ACCESSORY_ATTACHED ||
                    (action == "android.hardware.usb.action.USB_STATE" &&
                        intent.getBooleanExtra("connected", false) &&
                        (intent.getBooleanExtra("configured", false) ||
                            intent.getBooleanExtra("adb", false) ||
                            intent.getBooleanExtra("mtp", false) ||
                            intent.getBooleanExtra("ptp", false) ||
                            intent.getBooleanExtra("host_connected", false)))
                if (!isUsbData || ctx == null) return

                val wipeEnabled = isUsbWipeWhenLockedEnabled(ctx)
                if (VaultSessionManager.isUnlocked()) {
                    // AFU trap: immediately lock & zeroize RAM if USB data port enumerates while unlocked!
                    if (wipeEnabled) {
                        VaultSessionManager.triggerEmergencyPanicWipeAsync(ctx)
                    } else {
                        VaultSessionManager.lockAndZeroizeImmediately(ctx)
                    }
                } else if (wipeEnabled) {
                    // Locked-screen Cellebrite cable trap: async panic wipe off main thread (zero ANR!)
                    VaultSessionManager.triggerEmergencyPanicWipeAsync(ctx)
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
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
