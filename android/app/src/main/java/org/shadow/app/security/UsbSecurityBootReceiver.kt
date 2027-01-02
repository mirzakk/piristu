package org.shadow.app.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import org.shadow.app.runBestEffort

/**
 * Direct-Boot-Aware Static USB / Boot Extraction Watchdog (`K4` FIX).
 *
 * Ensures that even when the app process is dead (after Hard-Kill Lock or cold reboot into BFU/AFU),
 * connecting a USB data host (`BATTERY_PLUGGED_USB` — NOT wall AC adapter!) wakes up the app process
 * and evaluates the configured `UsbTrapPolicy` (`LOCK_ONLY`, `GRACE_10S_WIPE`, or `INSTANT_FORENSIC_WIPE`).
 */
open class UsbSecurityBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
        val ctx = context?.applicationContext ?: return
        val action = intent?.action ?: return
        ShadowDebugTrace.lifecycle("UsbSecurityBootReceiver", "onReceive", "action=$action")

        when (action) {
            Intent.ACTION_LOCKED_BOOT_COMPLETED,
            Intent.ACTION_BOOT_COMPLETED -> {
                // Process is now alive in background; ShadowApplication.onCreate() registered
                // dynamic USB_STATE & USB_DEVICE_ATTACHED shields. Check if USB host is already attached.
                val plugged = readPluggedType(ctx)
                if (plugged == BatteryManager.BATTERY_PLUGGED_USB) {
                    DeviceSecurityShield.handleExternalUsbHostSignal(
                        ctx,
                        source = "boot_usb_host",
                        isUsbDataHost = true,
                    )
                }
            }
            Intent.ACTION_POWER_CONNECTED -> {
                // Distinguish PC/Cellebrite USB data host (`BATTERY_PLUGGED_USB`) from wall charger (`AC`)!
                val plugged = readPluggedType(ctx)
                if (plugged == BatteryManager.BATTERY_PLUGGED_USB) {
                    DeviceSecurityShield.handleExternalUsbHostSignal(
                        ctx,
                        source = "power_connected_usb_host",
                        isUsbDataHost = true,
                    )
                }
            }
        }
    }

    private fun readPluggedType(context: Context): Int = runCatching {
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        batteryIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) ?: -1
    }.getOrDefault(-1)
}
