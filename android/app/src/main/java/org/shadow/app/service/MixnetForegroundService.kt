package org.shadow.app.service

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.IBinder
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.shadow.app.R
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.VaultSessionManager
import java.io.File
import org.shadow.app.runBestEffort

/**
 * Zero-FCM / Zero-GMS Background Mixnet & Cover-Traffic Service (`VLN-57`, `MIS-03` FIXED!).
 *
 * - NEVER runs before vault unlock or while launcher camouflage is active (`VLN-57`: zero
 *   foreground notification giveaway during border search!).
 * - When locked WITH `LockedBackgroundSpooler` armed (`MIS-03`), ticks `runLockedSpoolerTick`
 *   using ONLY the ephemeral public KEM key (ZERO vault private keys in RAM!).
 * - Promotes to `DATA_SYNC | MICROPHONE` ONLY during active voice calls when `RECORD_AUDIO` granted.
 * - Handles Android 15 `onTimeout` cleanly.
 */
class MixnetForegroundService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + ShadowDispatchers.CryptoIo)
    private var roamingCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetworkHandle: Long = -1L

    override fun onCreate() {
        super.onCreate()
        ensureNeutralNotificationChannel()
        if (!VaultSessionManager.isUnlocked() && !VaultSessionManager.isLockedSpoolerArmed()) {
            // Satisfy startForegroundService() contract briefly if launched as FGS before stopping!
            promoteForegroundType(includeMicrophone = false)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        if (!promoteForegroundType(includeMicrophone = false)) {
            stopSelf()
            return
        }
        registerRoamingWatcher()
        val spoolPath = File(File(filesDir, "shadow_forensic_vault"), "spool.enc").absolutePath

        serviceScope.launch {
            while (isActive) {
                if (VaultSessionManager.isUnlocked()) {
                    // LIVE-BUG-13 FIX: When the Compose UI is in the foreground, ShadowAppRoot
                    // already owns the poll loop — avoid double-polling & starving CryptoIo!
                    if (VaultSessionManager.isAppInForeground()) {
                        delay(2_500L)
                        continue
                    }
                    val resp = ShadowCoreBridge.pollMixnetInbound()
                    if (resp.optString("status") == "ok") {
                        val data = resp.optJSONObject("data")
                        val newContacts = data?.optInt("new_contacts", 0) ?: 0
                        if (newContacts > 0) {
                            VaultSessionManager.notifyNewContactPaired()
                        }
                        val events = data?.optInt("new_events", 0) ?: 0
                        val incomingCalls = ShadowCoreBridge.listIncomingCallsDetailed()
                        if (incomingCalls.isNotEmpty() || events > 0 || newContacts > 0) {
                            postNeutralSyncUpdate()
                        }
                    }
                    delay(2_000L)
                } else if (VaultSessionManager.isLockedSpoolerArmed()) {
                    val tick = ShadowCoreBridge.runLockedSpoolerTick(spoolPath)
                    val tickData = tick.optJSONObject("data")
                    val gotNew = (tickData?.optBoolean("got_new", false) == true) ||
                        (tickData?.optBoolean("captured_now", false) == true) ||
                        ((tickData?.optInt("captured_now", 0) ?: 0) > 0)
                    ShadowDebugTrace.lifecycle("MixnetForegroundService", "lockedSpoolerTick", "status=${tick.optString("status")} gotNew=$gotNew")
                    if (gotNew && AppCamouflageManager.currentMode(this@MixnetForegroundService) == CamouflageMode.SHADOW) {
                        postNeutralSyncUpdate()
                    }
                    delay(5_000L)
                } else {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    break
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
                return START_NOT_STICKY
            }
            ACTION_PROMOTE_CALL_MIC -> {
                val hasMic = ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.RECORD_AUDIO
                ) == PackageManager.PERMISSION_GRANTED
                if (!promoteForegroundType(includeMicrophone = hasMic)) {
                    stopSelf(startId)
                }
            }
            ACTION_DEMOTE_DATA_SYNC -> {
                if (!promoteForegroundType(includeMicrophone = false)) {
                    stopSelf(startId)
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(startId)
    }

    override fun onDestroy() {
        unregisterRoamingWatcher()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun registerRoamingWatcher() {
        runBestEffort {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    val handle = network.networkHandle
                    if (lastNetworkHandle != -1L && lastNetworkHandle != handle) {
                        ShadowDebugTrace.net("ROAMING", "networkChanged", "old=$lastNetworkHandle new=$handle")
                        // Wi-Fi <-> 4G/5G roaming detected: purge all PQ-Noise/Tor/I2P pools immediately!
                        serviceScope.launch {
                            runBestEffort("roaming_purge") { ShadowCoreBridge.notifyNetworkRoaming() }
                        }
                    }
                    lastNetworkHandle = handle
                }
            }
            cm.registerDefaultNetworkCallback(cb)
            roamingCallback = cb
        }
    }

    private fun unregisterRoamingWatcher() {
        val cb = roamingCallback ?: return
        roamingCallback = null
        runBestEffort {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun promoteForegroundType(includeMicrophone: Boolean): Boolean {
        val notif = buildNeutralNotification(getString(R.string.sync_notif_idle))
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val baseType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            }
            val type = if (includeMicrophone && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                baseType or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            } else {
                baseType
            }
            runCatching { startForeground(NOTIFICATION_ID, notif, type) }
                .map { true }
                .getOrElse {
                    runCatching {
                        startForeground(
                            NOTIFICATION_ID,
                            notif,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                        )
                        true
                    }.getOrDefault(false)
                }
        } else {
            runCatching {
                startForeground(NOTIFICATION_ID, notif)
                true
            }.getOrDefault(false)
        }
    }

    private fun ensureNeutralNotificationChannel() {
        val mgr = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.sync_channel_name),
            NotificationManager.IMPORTANCE_MIN
        ).apply {
            setShowBadge(false)
            lockscreenVisibility = Notification.VISIBILITY_SECRET
        }
        mgr.createNotificationChannel(channel)
    }

    private fun postNeutralSyncUpdate() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }
        val mgr = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        // Single neutral updating notification (no secondary forensic giveaway notification!)
        mgr.notify(
            NOTIFICATION_ID,
            buildNeutralNotification(getString(R.string.sync_notif_update))
        )
    }

    private fun buildNeutralNotification(subtitle: String): Notification {
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.sync_notif_title))
            .setContentText(subtitle)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "shadow_neutral_sync"
        private const val NOTIFICATION_ID = 4096
        private const val ACTION_PROMOTE_CALL_MIC = "org.shadow.app.action.PROMOTE_MIC"
        private const val ACTION_DEMOTE_DATA_SYNC = "org.shadow.app.action.DEMOTE_DATA_SYNC"
        private const val ACTION_STOP = "org.shadow.app.action.STOP_SYNC"

        fun startDataSync(context: Context) {
            // VLN-57 FIX: Never launch visible foreground sync before unlock or in camouflage!
            if (!VaultSessionManager.isUnlocked() && !VaultSessionManager.isLockedSpoolerArmed()) {
                return
            }
            if (AppCamouflageManager.currentMode(context) != CamouflageMode.SHADOW &&
                !VaultSessionManager.isUnlocked()
            ) {
                return
            }
            runBestEffort {
                ContextCompat.startForegroundService(
                    context,
                    Intent(context, MixnetForegroundService::class.java)
                )
            }
        }

        fun stop(context: Context) {
            runBestEffort {
                val stopIntent = Intent(context, MixnetForegroundService::class.java)
                context.stopService(stopIntent)
            }
        }

        fun promoteForVoiceCall(context: Context) {
            if (!VaultSessionManager.isUnlocked()) return
            runBestEffort {
                val intent = Intent(context, MixnetForegroundService::class.java).setAction(ACTION_PROMOTE_CALL_MIC)
                if (VaultSessionManager.isAppInForeground()) {
                    ContextCompat.startForegroundService(context, intent)
                } else {
                    context.startService(intent)
                }
            }
        }

        fun demoteAfterVoiceCall(context: Context) {
            if (!VaultSessionManager.isUnlocked() && !VaultSessionManager.isLockedSpoolerArmed()) {
                stop(context)
                return
            }
            runBestEffort {
                val intent = Intent(context, MixnetForegroundService::class.java).setAction(ACTION_DEMOTE_DATA_SYNC)
                if (VaultSessionManager.isAppInForeground()) {
                    ContextCompat.startForegroundService(context, intent)
                } else {
                    context.startService(intent)
                }
            }
        }
    }
}
