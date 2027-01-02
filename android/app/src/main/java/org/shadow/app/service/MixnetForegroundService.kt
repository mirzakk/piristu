package org.shadow.app.service

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.RingtoneManager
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
import org.shadow.app.MainActivity
import org.shadow.app.R
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.security.VaultSessionManager
import java.io.File
import org.shadow.app.runBestEffort

/**
 * Zero-FCM / Zero-GMS Background Mixnet, Cover-Traffic & Incoming Call Alert Service (`Y1`, `D3`, `O2`).
 *
 * - Runs off `ShadowDispatchers.NetworkSyncIo` (NEVER blocks Vault UI or Live Voice lanes!).
 * - Scales polling & cover cadence dynamically via `AdaptiveTrafficPolicy` (`D3`).
 * - Dual channels: silent `local_bg_sync` (`IMPORTANCE_MIN`) + `local_bg_alert` (`IMPORTANCE_HIGH`)
 *   for background `FullScreenIntent` incoming call alerts & locked-spooler neutral notifications!
 * - Recovers seamlessly from Android 15+ (`API 35+`) 6-hour `onTimeout` via `MixnetSyncJobService`!
 */
open class MixnetForegroundService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + ShadowDispatchers.NetworkSyncIo)
    private var roamingCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetworkHandle: Long = -1L

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannels(this)
        if (!VaultSessionManager.isUnlocked() && !VaultSessionManager.isLockedSpoolerArmed()) {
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
        val spoolPath = File(StealthStorageConfig.vaultDir(this), "spool.enc").absolutePath

        serviceScope.launch {
            while (isActive) {
                if (VaultSessionManager.isUnlocked()) {
                    val budget = AdaptiveTrafficPolicy.evaluate(
                        this@MixnetForegroundService,
                        lockedSpooler = false
                    )
                    if (VaultSessionManager.isAppInForeground()) {
                        delay(budget.pollIntervalMs.coerceAtLeast(2_500L))
                        continue
                    }
                    val resp = ShadowCoreBridge.pollMixnetInbound()
                    if (resp.optString("status") == "ok") {
                        val data = resp.optJSONObject("data")
                        val newContacts = data?.optInt("new_contacts", 0) ?: 0
                        val admitted = data?.optInt("admitted_group_members", 0) ?: 0
                        val joinedGroups = data?.optInt("joined_groups", 0) ?: 0
                        val events = data?.optInt("new_events", 0) ?: 0
                        if (newContacts > 0) {
                            VaultSessionManager.notifyNewContactPaired()
                        } else if (events > 0 || admitted > 0 || joinedGroups > 0) {
                            VaultSessionManager.notifyInboundSyncUpdated()
                        }
                        val incomingCalls = ShadowCoreBridge.listIncomingCallsDetailed()
                        if (incomingCalls.isNotEmpty()) {
                            VaultSessionManager.notifyInboundSyncUpdated()
                            postIncomingCallAlert(this@MixnetForegroundService)
                        } else if (events > 0 || newContacts > 0 || joinedGroups > 0) {
                            postHighPriorityNeutralAlert(this@MixnetForegroundService)
                        }
                    }
                    delay(budget.pollIntervalMs)
                } else if (VaultSessionManager.isLockedSpoolerArmed()) {
                    val budget = AdaptiveTrafficPolicy.evaluate(
                        this@MixnetForegroundService,
                        lockedSpooler = true
                    )
                    val tick = ShadowCoreBridge.runLockedSpoolerTick(spoolPath)
                    val tickData = tick.optJSONObject("data")
                    val gotNew = (tickData?.optBoolean("got_new", false) == true) ||
                        (tickData?.optBoolean("captured_now", false) == true) ||
                        ((tickData?.optInt("captured_now", 0) ?: 0) > 0)
                    ShadowDebugTrace.lifecycle(
                        "MixnetForegroundService",
                        "lockedSpoolerTick",
                        "status=${tick.optString("status")} gotNew=$gotNew pollMs=${budget.pollIntervalMs}"
                    )
                    if (gotNew && AppCamouflageManager.currentMode(this@MixnetForegroundService) == CamouflageMode.SHADOW) {
                        postHighPriorityNeutralAlert(this@MixnetForegroundService)
                    }
                    delay(budget.pollIntervalMs.coerceAtLeast(5_000L))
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
        // Y1 FIX: Android 15+ 6-hour DATA_SYNC FGS cap -> hand off seamlessly to JobScheduler!
        ShadowDebugTrace.lifecycle("MixnetForegroundService", "onTimeout", "fgsType=$fgsType schedulingJobFallback=true")
        MixnetSyncJobService.scheduleRecoveryJobs(this)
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

    private fun buildNeutralNotification(subtitle: String): Notification {
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.sync_notif_title))
            .setContentText(subtitle)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "local_bg_sync"
        private const val ALERT_CHANNEL_ID = "local_bg_alert"
        private const val NOTIFICATION_ID = 4096
        private const val ALERT_NOTIFICATION_ID = 4099
        private const val CALL_NOTIFICATION_ID = 4100
        private const val ACTION_PROMOTE_CALL_MIC = "com.localtools.action.PROMOTE_MIC"
        private const val ACTION_DEMOTE_DATA_SYNC = "com.localtools.action.DEMOTE_DATA_SYNC"
        private const val ACTION_STOP = "com.localtools.action.STOP_SYNC"

        fun ensureNotificationChannels(context: Context) {
            val mgr = context.getSystemService(NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val silentChannel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.sync_channel_name),
                NotificationManager.IMPORTANCE_MIN
            ).apply {
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            }
            mgr.createNotificationChannel(silentChannel)

            val alertChannel = NotificationChannel(
                ALERT_CHANNEL_ID,
                context.getString(R.string.sync_notif_title),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
                enableVibration(true)
                val ringUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
                setSound(
                    ringUri,
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build()
                )
            }
            mgr.createNotificationChannel(alertChannel)
        }

        private fun hasPostNotificationsPermission(context: Context): Boolean {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) == PackageManager.PERMISSION_GRANTED
            } else {
                true
            }
        }

        private fun buildLaunchPendingIntent(context: Context, requestCode: Int): PendingIntent {
            val targetClass = if (StealthStorageConfig.isChameleonBuild) {
                com.localtools.core.MainHostActivity::class.java
            } else {
                MainActivity::class.java
            }
            val intent = Intent(context, targetClass).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            return PendingIntent.getActivity(
                context,
                requestCode,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }

        /** Y1 FIX: High-priority background incoming-call notification with FullScreenIntent! */
        fun postIncomingCallAlert(context: Context) {
            if (!hasPostNotificationsPermission(context)) return
            ensureNotificationChannels(context)
            runBestEffort {
                val mgr = context.getSystemService(NOTIFICATION_SERVICE) as? NotificationManager ?: return@runBestEffort
                val pi = buildLaunchPendingIntent(context, 4100)
                val notif = Notification.Builder(context, ALERT_CHANNEL_ID)
                    .setContentTitle(context.getString(R.string.sync_notif_title))
                    .setContentText(context.getString(R.string.sync_notif_update))
                    .setSmallIcon(android.R.drawable.sym_call_incoming)
                    .setCategory(Notification.CATEGORY_CALL)
                    .setVisibility(Notification.VISIBILITY_SECRET)
                    .setAutoCancel(true)
                    .setContentIntent(pi)
                    .setFullScreenIntent(pi, true)
                    .build()
                mgr.notify(CALL_NOTIFICATION_ID, notif)
            }
        }

        /** Y1 FIX: High-priority zero-metadata neutral alert for locked spooler / background messages! */
        fun postHighPriorityNeutralAlert(context: Context) {
            if (!hasPostNotificationsPermission(context)) return
            ensureNotificationChannels(context)
            runBestEffort {
                val mgr = context.getSystemService(NOTIFICATION_SERVICE) as? NotificationManager ?: return@runBestEffort
                val pi = buildLaunchPendingIntent(context, 4099)
                val notif = Notification.Builder(context, ALERT_CHANNEL_ID)
                    .setContentTitle(context.getString(R.string.sync_notif_title))
                    .setContentText(context.getString(R.string.sync_notif_update))
                    .setSmallIcon(android.R.drawable.stat_notify_sync)
                    .setCategory(Notification.CATEGORY_MESSAGE)
                    .setVisibility(Notification.VISIBILITY_SECRET)
                    .setAutoCancel(true)
                    .setContentIntent(pi)
                    .build()
                mgr.notify(ALERT_NOTIFICATION_ID, notif)
            }
        }

        fun clearTransientAlerts(context: Context) {
            runBestEffort {
                val mgr = context.getSystemService(NOTIFICATION_SERVICE) as? NotificationManager ?: return@runBestEffort
                mgr.cancel(ALERT_NOTIFICATION_ID)
                mgr.cancel(CALL_NOTIFICATION_ID)
            }
        }

        fun startDataSync(context: Context) {
            if (!VaultSessionManager.isUnlocked() && !VaultSessionManager.isLockedSpoolerArmed()) {
                return
            }
            if (AppCamouflageManager.currentMode(context) != CamouflageMode.SHADOW &&
                !VaultSessionManager.isUnlocked()
            ) {
                return
            }
            MixnetSyncJobService.scheduleRecoveryJobs(context)
            runBestEffort {
                ContextCompat.startForegroundService(
                    context,
                    Intent(context, StealthStorageConfig.syncServiceClass())
                )
            }
        }

        fun startLockedSpooler(context: Context) {
            if (!VaultSessionManager.isLockedSpoolerArmed()) return
            if (AppCamouflageManager.currentMode(context) != CamouflageMode.SHADOW) return
            MixnetSyncJobService.scheduleRecoveryJobs(context)
            runBestEffort {
                ContextCompat.startForegroundService(
                    context,
                    Intent(context, StealthStorageConfig.syncServiceClass())
                )
            }
        }

        fun stop(context: Context) {
            MixnetSyncJobService.cancelAll(context)
            clearTransientAlerts(context)
            runBestEffort {
                val stopIntent = Intent(context, StealthStorageConfig.syncServiceClass())
                context.stopService(stopIntent)
            }
        }

        fun promoteForVoiceCall(context: Context) {
            if (!VaultSessionManager.isUnlocked()) return
            runBestEffort {
                val intent = Intent(context, StealthStorageConfig.syncServiceClass()).setAction(ACTION_PROMOTE_CALL_MIC)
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
                val intent = Intent(context, StealthStorageConfig.syncServiceClass()).setAction(ACTION_DEMOTE_DATA_SYNC)
                if (VaultSessionManager.isAppInForeground()) {
                    ContextCompat.startForegroundService(context, intent)
                } else {
                    context.startService(intent)
                }
            }
        }
    }
}
