package org.shadow.app.security

import android.app.Service
import android.content.Context
import com.localtools.core.MediaSanitizerService
import com.localtools.core.SyncJobWorkerService
import com.localtools.core.SyncWorkerService
import org.shadow.app.BuildConfig
import org.shadow.app.service.IsolatedCdrService
import org.shadow.app.service.MixnetForegroundService
import org.shadow.app.service.MixnetSyncJobService
import java.io.File

/**
 * Single source of truth for storage paths, container filename, Keystore aliases, SharedPreferences,
 * service classes, and brand-safe display strings across `standard`, `chameleonCalc`, and `chameleonNotes`.
 *
 * Uses compile-time `BuildConfig.IS_CHAMELEON` constants so R8 dead-code-eliminates all `"Piristu"`
 * and `"shadow"` literals from Chameleon release DEX files!
 */
object StealthStorageConfig {
    val isChameleonBuild: Boolean
        get() = BuildConfig.IS_CHAMELEON

    val chameleonMode: String
        get() = BuildConfig.CHAMELEON_MODE

    val nativeLibName: String
        get() = BuildConfig.NATIVE_LIB_NAME

    val vaultSubdirName: String
        get() = BuildConfig.STORAGE_SUBDIR

    val containerFileName: String
        get() = BuildConfig.CONTAINER_FILE

    val pepperFileName: String
        get() = BuildConfig.PEPPER_FILE

    val defaultSlabMib: Long
        get() = BuildConfig.DEFAULT_SLAB_MIB.toLong()

    val shieldPrefsName: String
        get() = if (BuildConfig.IS_CHAMELEON) "${BuildConfig.PREFS_PREFIX}guard" else "shadow_shield_prefs"

    val fido2PrefsName: String
        get() = if (BuildConfig.IS_CHAMELEON) "${BuildConfig.PREFS_PREFIX}hw_token" else "shadow_fido2_prefs"

    val airgapExportFileName: String
        get() = if (BuildConfig.IS_CHAMELEON) "sync_export.bin.b64" else "shadow_airgap_export.shdw.b64"

    fun keystoreAlias(suffix: String): String =
        if (BuildConfig.IS_CHAMELEON) "com.localtools.k.$suffix" else "org.shadow.vault.$suffix"

    fun vaultDir(context: Context): File = File(context.filesDir, vaultSubdirName)

    fun vaultContainerFile(context: Context): File = File(vaultDir(context), containerFileName)

    fun pepperFile(context: Context): File = File(context.filesDir, pepperFileName)

    fun syncServiceClass(): Class<out Service> =
        if (BuildConfig.IS_CHAMELEON) SyncWorkerService::class.java else MixnetForegroundService::class.java

    fun syncJobServiceClass(): Class<out android.app.job.JobService> =
        if (BuildConfig.IS_CHAMELEON) SyncJobWorkerService::class.java else MixnetSyncJobService::class.java

    fun cdrServiceClass(): Class<out Service> =
        if (BuildConfig.IS_CHAMELEON) MediaSanitizerService::class.java else IsolatedCdrService::class.java

    fun defaultChameleonCamouflageMode(): CamouflageMode = when (BuildConfig.CHAMELEON_MODE) {
        "CALCULATOR" -> CamouflageMode.CALCULATOR
        "NOTES" -> CamouflageMode.NOTES
        else -> CamouflageMode.SHADOW
    }

    /** Compile-time R8 constant-folded brand label so Chameleon DEX contains ZERO brand tokens! */
    fun brandName(): String = if (BuildConfig.IS_CHAMELEON) "Vault" else "Piristu"

    /** Neutral FIDO2 Relying Party ID (zero brand leakage on hardware keys!). */
    fun fido2RpId(): String = if (BuildConfig.IS_CHAMELEON) "vault.local" else "piristu.local"

    /**
     * Runtime-reconstructed protocol URI schemes (XOR 0x5A) so Chameleon builds keep 100% full
     * QR/Invite/Air-Gap interoperability with standard builds while leaving ZERO brand literals
     * in Chameleon DEX string pools!
     */
    private fun decodeSchemeToken(masked: ByteArray): String {
        val out = CharArray(masked.size)
        for (i in masked.indices) {
            out[i] = ((masked[i].toInt() and 0xFF) xor 0x5A).toChar()
        }
        return String(out)
    }

    // Primary & legacy wire protocol prefixes ("p...u", "s...w")
    val schemePrimary: String by lazy {
        decodeSchemeToken(byteArrayOf(0x2A, 0x33, 0x28, 0x33, 0x29, 0x2E, 0x2F))
    }
    val schemeLegacy: String by lazy {
        decodeSchemeToken(byteArrayOf(0x29, 0x32, 0x3B, 0x3E, 0x35, 0x2D))
    }
    val primaryInviteCompactPrefix: String by lazy { "$schemePrimary://i/" }
    val legacyInviteCompactPrefix: String by lazy { "$schemeLegacy://i/" }
    val primaryInviteFullPrefix: String by lazy { "$schemePrimary://invite/" }
    val legacyInviteFullPrefix: String by lazy { "$schemeLegacy://invite/" }
    val primaryGroupCompactPrefix: String by lazy { "$schemePrimary://g/" }
    val legacyGroupCompactPrefix: String by lazy { "$schemeLegacy://g/" }
    val primaryGroupFullPrefix: String by lazy { "$schemePrimary://group-join/" }
    val legacyGroupFullPrefix: String by lazy { "$schemeLegacy://group-join/" }
    val primaryQrPrefix: String by lazy { "$schemePrimary-qr://" }
    val legacyQrPrefix: String by lazy { "$schemeLegacy-qr://" }
    val primaryQrPartPrefix: String by lazy { "$schemePrimary-qr-part://" }
    val legacyQrPartPrefix: String by lazy { "$schemeLegacy-qr-part://" }
    val legacyContactRefPrefix: String by lazy { "$schemeLegacy://contact/" }
    val primaryEmptyUri: String by lazy { "$schemePrimary://empty" }

    fun normalizeQrDropletUri(raw: String): String {
        val trimmed = raw.trim()
        return if (trimmed.startsWith(primaryQrPrefix)) {
            legacyQrPrefix + trimmed.removePrefix(primaryQrPrefix)
        } else {
            trimmed
        }
    }

    fun isQrPartFrame(raw: String): Boolean =
        raw.startsWith(legacyQrPartPrefix) || raw.startsWith(primaryQrPartPrefix)
}
