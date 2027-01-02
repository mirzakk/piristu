package org.shadow.app.security

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import org.json.JSONObject
import org.shadow.app.runBestEffort
import java.util.Base64

/**
 * Forensic-Clean Hardware-Encrypted Security Preferences (`Y6` FIX).
 *
 * Replaces ALL plaintext security/hardening keys (`usb_wipe_when_locked`, `snatch_lock_enabled`,
 * `strict_tamper_enforcement`, `hard_kill_on_lock`, `lock_on_screen_off_calls`,
 * `auth_bound_pepper_enabled`, `prefer_passphrase_pad`, `vault_slab_mib`, etc.) with a SINGLE
 * Android Keystore AES-256-GCM sealed JSON blob stored under the neutral key `"k0"`.
 *
 * On first access, any legacy plaintext keys are migrated into `"k0"` and immediately purged
 * via synchronous `commit()` so AFU inspection of `shared_prefs` XML files reveals ZERO security
 * configuration metadata!
 */
object EncryptedShieldPrefs {
    private const val SEALED_BLOB_KEY = "k0"

    private val LEGACY_PLAINTEXT_KEYS = listOf(
        "usb_wipe_when_locked",
        "strict_tamper_enforcement",
        "snatch_lock_enabled",
        "hard_kill_on_lock",
        "lock_on_screen_off_calls",
        "auth_bound_pepper_enabled",
        "prefer_passphrase_pad",
        "vault_slab_mib",
        "snatch_sensitivity",
        "usb_trap_mode",
        "trusted_fido2_usb_vid",
        "trusted_fido2_usb_pid",
        "trusted_fido2_usb_serial",
    )

    private val prefsLock = Any()

    @Volatile
    private var cachedJson: JSONObject? = null

    /** Pure codec interface allowing deterministic JVM unit testing without Android Keystore. */
    internal interface BlobCodec {
        fun seal(plaintext: ByteArray): ByteArray?
        fun open(sealed: ByteArray): ByteArray?
    }

    private val hardwareCodec = object : BlobCodec {
        override fun seal(plaintext: ByteArray): ByteArray? =
            HardwareKeystore.sealLocalConfigBytes(plaintext)

        override fun open(sealed: ByteArray): ByteArray? =
            HardwareKeystore.openLocalConfigBytes(sealed)
    }

    private fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(
            StealthStorageConfig.shieldPrefsName,
            Context.MODE_PRIVATE
        )

    internal fun loadOrMigrateLocked(
        sp: SharedPreferences,
        codec: BlobCodec,
    ): JSONObject {
        val existingB64 = sp.getString(SEALED_BLOB_KEY, null)
        val obj = if (!existingB64.isNullOrBlank()) {
            runCatching {
                val raw = Base64.getDecoder().decode(existingB64)
                val plain = codec.open(raw)
                if (plain != null) {
                    try {
                        JSONObject(String(plain, Charsets.UTF_8))
                    } finally {
                        plain.fill(0)
                    }
                } else {
                    JSONObject()
                }
            }.getOrElse { JSONObject() }
        } else {
            JSONObject()
        }

        // Migrate any legacy plaintext keys into the encrypted JSON blob and strip them immediately!
        val allEntries = sp.all
        var migratedAny = false
        for (legacyKey in LEGACY_PLAINTEXT_KEYS) {
            if (allEntries.containsKey(legacyKey)) {
                val v = allEntries[legacyKey]
                if (!obj.has(legacyKey) && v != null) {
                    obj.put(legacyKey, v)
                }
                migratedAny = true
            }
        }
        // Also strip any unknown plaintext keys other than SEALED_BLOB_KEY
        val strayKeys = allEntries.keys.filter { it != SEALED_BLOB_KEY }
        if (migratedAny || strayKeys.isNotEmpty()) {
            persistLocked(sp, obj, codec, removeKeys = strayKeys)
        }
        return obj
    }

    internal fun persistLocked(
        sp: SharedPreferences,
        obj: JSONObject,
        codec: BlobCodec,
        removeKeys: List<String> = emptyList(),
    ): Boolean {
        val plain = obj.toString().toByteArray(Charsets.UTF_8)
        return try {
            val sealed = codec.seal(plain) ?: return false
            val b64 = Base64.getEncoder().encodeToString(sealed)
            sp.edit(commit = true) {
                for (k in removeKeys) {
                    remove(k)
                }
                for (k in LEGACY_PLAINTEXT_KEYS) {
                    remove(k)
                }
                putString(SEALED_BLOB_KEY, b64)
            }
            true
        } finally {
            plain.fill(0)
        }
    }

    private fun readRootLocked(context: Context): JSONObject {
        cachedJson?.let { return it }
        val loaded = loadOrMigrateLocked(prefs(context), hardwareCodec)
        cachedJson = loaded
        return loaded
    }

    fun getBoolean(context: Context, key: String, default: Boolean): Boolean = synchronized(prefsLock) {
        val root = readRootLocked(context)
        if (root.has(key)) root.optBoolean(key, default) else default
    }

    fun putBoolean(context: Context, key: String, value: Boolean) = synchronized(prefsLock) {
        val root = readRootLocked(context)
        root.put(key, value)
        persistLocked(prefs(context), root, hardwareCodec)
    }

    fun getInt(context: Context, key: String, default: Int): Int = synchronized(prefsLock) {
        val root = readRootLocked(context)
        if (root.has(key)) root.optInt(key, default) else default
    }

    fun putInt(context: Context, key: String, value: Int) = synchronized(prefsLock) {
        val root = readRootLocked(context)
        root.put(key, value)
        persistLocked(prefs(context), root, hardwareCodec)
    }

    fun getString(context: Context, key: String, default: String = ""): String = synchronized(prefsLock) {
        val root = readRootLocked(context)
        if (root.has(key)) root.optString(key, default) else default
    }

    fun putString(context: Context, key: String, value: String) = synchronized(prefsLock) {
        val root = readRootLocked(context)
        root.put(key, value)
        persistLocked(prefs(context), root, hardwareCodec)
    }

    fun remove(context: Context, key: String) = synchronized(prefsLock) {
        val root = readRootLocked(context)
        root.remove(key)
        persistLocked(prefs(context), root, hardwareCodec)
    }

    /** Force immediate migration of any legacy plaintext keys even before individual getters run. */
    fun migrateLegacyPlaintextNow(context: Context) = synchronized(prefsLock) {
        cachedJson = loadOrMigrateLocked(prefs(context), hardwareCodec)
    }

    fun clearCacheAndWipe(context: Context) = synchronized(prefsLock) {
        cachedJson = null
        runBestEffort {
            prefs(context).edit(commit = true) { clear() }
        }
        runBestEffort {
            context.applicationContext.deleteSharedPreferences(StealthStorageConfig.shieldPrefsName)
        }
    }
}
