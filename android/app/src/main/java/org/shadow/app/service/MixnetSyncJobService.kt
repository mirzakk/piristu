package org.shadow.app.service

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.PowerManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.runBestEffort
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.security.VaultSessionManager
import java.io.File

/**
 * Zero-GMS Android 15+ (`API 35+`) 6-Hour FGS Timeout Recovery & Doze-Safe Sync Job (`Y1` FIX).
 *
 * Scheduled automatically whenever `MixnetForegroundService.onTimeout()` fires or while locked
 * spooler is armed. Acquires a strictly bounded 8-second `PARTIAL_WAKE_LOCK` (`try/finally release`),
 * runs either an unlocked inbound poll or a locked spooler tick (zero private keys in RAM!), posts
 * high-priority incoming-call / neutral activity alerts, and attempts clean FGS restart if unlocked.
 */
open class MixnetSyncJobService : JobService() {
    private val jobScope = CoroutineScope(SupervisorJob() + ShadowDispatchers.NetworkSyncIo)

    override fun onStartJob(params: JobParameters?): Boolean {
        val unlocked = VaultSessionManager.isUnlocked()
        val spoolArmed = VaultSessionManager.isLockedSpoolerArmed()
        if (!unlocked && !spoolArmed) {
            return false
        }
        jobScope.launch {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            val wakeLock = runCatching {
                pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "localtools:sync_job")?.apply {
                    setReferenceCounted(false)
                    acquire(MAX_WAKE_LOCK_MS)
                }
            }.getOrNull()
            try {
                if (VaultSessionManager.isUnlocked()) {
                    // Do not race the foreground UI poller while the user is actively viewing the app!
                    if (!VaultSessionManager.isAppInForeground()) {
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
                                MixnetForegroundService.postIncomingCallAlert(this@MixnetSyncJobService)
                            } else if (events > 0 || newContacts > 0 || joinedGroups > 0) {
                                MixnetForegroundService.postHighPriorityNeutralAlert(this@MixnetSyncJobService)
                            }
                        }
                    }
                    // Attempt clean FGS resume if allowed by OS
                    MixnetForegroundService.startDataSync(this@MixnetSyncJobService)
                } else if (VaultSessionManager.isLockedSpoolerArmed()) {
                    val spoolPath = File(StealthStorageConfig.vaultDir(this@MixnetSyncJobService), "spool.enc").absolutePath
                    val tick = ShadowCoreBridge.runLockedSpoolerTick(spoolPath)
                    val tickData = tick.optJSONObject("data")
                    val gotNew = (tickData?.optBoolean("got_new", false) == true) ||
                        (tickData?.optBoolean("captured_now", false) == true) ||
                        ((tickData?.optInt("captured_now", 0) ?: 0) > 0)
                    ShadowDebugTrace.lifecycle("MixnetSyncJobService", "spoolerTick", "gotNew=$gotNew")
                    if (gotNew && AppCamouflageManager.currentMode(this@MixnetSyncJobService) == CamouflageMode.SHADOW) {
                        MixnetForegroundService.postHighPriorityNeutralAlert(this@MixnetSyncJobService)
                    }
                }
            } finally {
                runBestEffort {
                    if (wakeLock?.isHeld == true) wakeLock.release()
                }
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        jobScope.cancel()
        return VaultSessionManager.isUnlocked() || VaultSessionManager.isLockedSpoolerArmed()
    }

    override fun onDestroy() {
        jobScope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val JOB_ID_PERIODIC = 4097
        private const val JOB_ID_IMMEDIATE = 4098
        private const val MAX_WAKE_LOCK_MS = 8_000L

        fun scheduleRecoveryJobs(context: Context) {
            if (!VaultSessionManager.isUnlocked() && !VaultSessionManager.isLockedSpoolerArmed()) {
                return
            }
            if (AppCamouflageManager.currentMode(context) != CamouflageMode.SHADOW &&
                !VaultSessionManager.isUnlocked()
            ) {
                return
            }
            runBestEffort {
                val js = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
                val comp = ComponentName(context, StealthStorageConfig.syncJobServiceClass())
                val periodic = JobInfo.Builder(JOB_ID_PERIODIC, comp)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(15L * 60L * 1000L)
                    .build()
                js.schedule(periodic)

                val immediate = JobInfo.Builder(JOB_ID_IMMEDIATE, comp)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setMinimumLatency(3_000L)
                    .setOverrideDeadline(45_000L)
                    .build()
                js.schedule(immediate)
            }
        }

        fun cancelAll(context: Context) {
            runBestEffort {
                val js = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
                js.cancel(JOB_ID_PERIODIC)
                js.cancel(JOB_ID_IMMEDIATE)
            }
        }
    }
}
