package org.shadow.app.service

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.os.BatteryManager
import android.os.PowerManager
import org.shadow.app.security.VaultSessionManager

/**
 * Adaptive Battery & Cellular Data Budget (`D3` FIX):
 * Dynamically scales polling and cover cadence based on charging state, Power Saver mode,
 * metered cellular network, and locked spooler state — keeping mobile battery & cellular data
 * transparent and bounded without disabling zero-GMS delivery!
 */
enum class TrafficBudgetTier {
    WIFI_OR_CHARGING,
    BATTERY_CELLULAR,
    POWER_SAVER_OR_LOCKED,
}

data class AdaptiveTrafficSnapshot(
    val tier: TrafficBudgetTier,
    val coverIntervalSecs: Int,
    val pollIntervalMs: Long,
    val estimatedMbPerHour: Double,
    val isCharging: Boolean,
    val isPowerSave: Boolean,
    val isMetered: Boolean,
)

object AdaptiveTrafficPolicy {
    fun evaluate(context: Context, lockedSpooler: Boolean = !VaultSessionManager.isUnlocked()): AdaptiveTrafficSnapshot {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val isPowerSave = runCatching { pm?.isPowerSaveMode == true }.getOrDefault(false)
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val isMetered = runCatching { cm?.isActiveNetworkMetered == true }.getOrDefault(false)
        val isCharging = runCatching {
            val statusIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            val plugged = statusIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
            plugged != 0
        }.getOrDefault(false)

        return classify(
            isCharging = isCharging,
            isPowerSave = isPowerSave,
            isMetered = isMetered,
            lockedSpooler = lockedSpooler,
        )
    }

    /** Pure deterministic classifier for unit tests & UI previews. */
    fun classify(
        isCharging: Boolean,
        isPowerSave: Boolean,
        isMetered: Boolean,
        lockedSpooler: Boolean,
    ): AdaptiveTrafficSnapshot {
        return when {
            isPowerSave || lockedSpooler -> AdaptiveTrafficSnapshot(
                tier = TrafficBudgetTier.POWER_SAVER_OR_LOCKED,
                coverIntervalSecs = 45,
                pollIntervalMs = 25_000L,
                estimatedMbPerHour = 0.32,
                isCharging = isCharging,
                isPowerSave = isPowerSave,
                isMetered = isMetered,
            )
            !isCharging && isMetered -> AdaptiveTrafficSnapshot(
                tier = TrafficBudgetTier.BATTERY_CELLULAR,
                coverIntervalSecs = 18,
                pollIntervalMs = 6_000L,
                estimatedMbPerHour = 0.85,
                isCharging = isCharging,
                isPowerSave = isPowerSave,
                isMetered = isMetered,
            )
            else -> AdaptiveTrafficSnapshot(
                tier = TrafficBudgetTier.WIFI_OR_CHARGING,
                coverIntervalSecs = 6,
                pollIntervalMs = 2_500L,
                estimatedMbPerHour = 2.40,
                isCharging = isCharging,
                isPowerSave = isPowerSave,
                isMetered = isMetered,
            )
        }
    }
}
