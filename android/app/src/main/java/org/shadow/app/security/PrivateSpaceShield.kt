package org.shadow.app.security

import android.content.Context
import android.content.Intent
import android.content.pm.LauncherApps
import android.os.Build
import android.os.Process
import android.os.UserManager
import android.provider.Settings
import org.shadow.app.ui.trEnNow

enum class OsProfileIsolationTier {
    ANDROID_15_PRIVATE_SPACE,
    MANAGED_WORK_PROFILE,
    PERSONAL_PROFILE_UNISOLATED,
}

data class OsProfileIsolationReport(
    val tier: OsProfileIsolationTier,
    val apiLevel: Int,
    val supportsPrivateSpace: Boolean,
    val isHardwareProfileIsolated: Boolean,
    val label: String,
    val guidance: String,
)

/**
 * Universal Android 9–16 (API 28–36) OS Hardware Profile Isolation Detector & Guided Setup Helper:
 * - Android 15–16 (API 35+): Detects Android's built-in **Private Space (`Özel Alan`)** hardware-encrypted
 *   separate user profile (zero root, zero ADB, zero PC!) where locking hides the app from launcher,
 *   Recents, Settings, and kills all processes at kernel level.
 * - Android 9–14 (API 28–34): Detects **Managed Work Profile** (`UserManager.isManagedProfile`) with
 *   independent Work Challenge encryption & instant profile pause.
 */
object PrivateSpaceShield {
    fun inspect(context: Context): OsProfileIsolationReport {
        val api = Build.VERSION.SDK_INT
        val supportsPrivateSpace = api >= 35
        val um = runCatching { context.getSystemService(Context.USER_SERVICE) as? UserManager }.getOrNull()

        // 1. Android 15–16 (API 35+) Private Space detection via LauncherApps.getLauncherUserInfo(myUserHandle)
        var inPrivateSpace = false
        if (api >= 35) {
            inPrivateSpace = runCatching {
                val la = context.getSystemService(Context.LAUNCHER_APPS_SERVICE) as? LauncherApps
                val handle = Process.myUserHandle()
                val method = LauncherApps::class.java.getMethod("getLauncherUserInfo", android.os.UserHandle::class.java)
                val info = method.invoke(la, handle)
                val typeMethod = info?.javaClass?.getMethod("getUserType")
                val userType = typeMethod?.invoke(info) as? String
                userType != null && userType.contains("PRIVATE", ignoreCase = true)
            }.getOrDefault(false)
        }

        // 2. Android 9–16 (API 28+) Managed Work Profile detection
        val inManagedWorkProfile = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                um?.isManagedProfile == true
            } else {
                val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? android.app.admin.DevicePolicyManager
                val admins = dpm?.activeAdmins.orEmpty()
                admins.any { dpm?.isProfileOwnerApp(it.packageName) == true }
            }
        }.getOrDefault(false)

        return when {
            inPrivateSpace -> OsProfileIsolationReport(
                tier = OsProfileIsolationTier.ANDROID_15_PRIVATE_SPACE,
                apiLevel = api,
                supportsPrivateSpace = true,
                isHardwareProfileIsolated = true,
                label = trEnNow("Android Özel Alan (Aktif ✓)", "Android Private Space (Active ✓)"),
                guidance = trEnNow(
                    "Uygulama donanım şifreli Android Özel Alan profilinde çalışıyor. Özel Alan kilitlendiğinde ana başlatıcıdan gizlenir ve süreç çekirdekten durdurulur.",
                    "Running inside Android's hardware-encrypted Private Space. Locking Private Space hides the app from launcher & kills processes at kernel level.",
                ),
            )
            inManagedWorkProfile -> OsProfileIsolationReport(
                tier = OsProfileIsolationTier.MANAGED_WORK_PROFILE,
                apiLevel = api,
                supportsPrivateSpace = supportsPrivateSpace,
                isHardwareProfileIsolated = true,
                label = trEnNow("İzole İş Profili (Aktif ✓)", "Isolated Work Profile (Active ✓)"),
                guidance = trEnNow(
                    "Uygulama ayrı şifreleme anahtarlı Android İş Profili içinde izole çalışıyor. İş Profilini duraklattığınızda tüm süreçler çekirdekçe kapatılır.",
                    "Running inside an isolated Android Work Profile with a separate storage key. Pausing the Work Profile terminates all processes at kernel level.",
                ),
            )
            supportsPrivateSpace -> OsProfileIsolationReport(
                tier = OsProfileIsolationTier.PERSONAL_PROFILE_UNISOLATED,
                apiLevel = api,
                supportsPrivateSpace = true,
                isHardwareProfileIsolated = false,
                label = trEnNow("Ana Profil (Özel Alan Önerilir)", "Personal Profile (Private Space Recommended)"),
                guidance = trEnNow(
                    "Android 15/16 tespit edildi! Root veya PC gerekmeden Ayarlar → Güvenlik ve Gizlilik → Özel Alan (Private Space) açıp bu APK'yı içine kurarak ekstra çekirdek/donanım izolasyonu kazanabilirsiniz.",
                    "Android 15/16 detected! With zero root or PC, open Settings → Security & Privacy → Private Space and install this APK inside for hardware-locked kernel profile isolation.",
                ),
            )
            else -> OsProfileIsolationReport(
                tier = OsProfileIsolationTier.PERSONAL_PROFILE_UNISOLATED,
                apiLevel = api,
                supportsPrivateSpace = false,
                isHardwareProfileIsolated = false,
                label = trEnNow("Ana Profil (İş Profili Önerilir)", "Personal Profile (Work Profile Recommended)"),
                guidance = trEnNow(
                    "Android $api cihazında ekstra donanım profil izolasyonu için bu APK'yı ayrı bir İş Profili (Shelter/Insular/MDM) içine kurup ayrı İş Kilidi (Work Challenge) etkinleştirebilirsiniz.",
                    "On Android API $api, install this APK inside a dedicated Work Profile with a separate Work Challenge PIN for kernel-enforced profile isolation.",
                ),
            )
        }
    }

    /** 1-tap Settings intent opening Privacy / Security (Private Space on Android 15–16, Security on Android 9–14). */
    fun openProfileIsolationSettings(context: Context): Boolean {
        val intents = listOf(
            Intent(Settings.ACTION_PRIVACY_SETTINGS),
            Intent(Settings.ACTION_SECURITY_SETTINGS),
            Intent(Settings.ACTION_SETTINGS),
        )
        for (intent in intents) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val launched = runCatching {
                context.startActivity(intent)
                true
            }.getOrDefault(false)
            if (launched) return true
        }
        return false
    }
}
