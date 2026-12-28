package org.shadow.app.security

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.edit
import org.json.JSONArray
import org.shadow.app.ui.trEnNow
import org.shadow.app.runBestEffort

enum class CamouflageMode(private val trLabel: String, private val enLabel: String, val aliasClass: String) {
    SHADOW("Piristu", "Piristu", "org.shadow.app.alias.ShadowLauncher"),
    CALCULATOR("Hesap Makinesi", "Calculator", "org.shadow.app.alias.CalculatorLauncher"),
    NOTES("Notlar", "Notes", "org.shadow.app.alias.NotesLauncher");

    val label: String
        get() = trEnNow(trLabel, enLabel)
}

/**
 * Physical border-search camouflage (`PRT-18`):
 * - Switches launcher alias between SHADOW, working Calculator, and working Notes,
 *   ALWAYS enabling the target alias BEFORE disabling prior aliases so the launcher never kills the app!
 * - Persists user-customizable secret triggers encrypted under HardwareKeystore AND innocent local decoy notes.
 * - Wipes all camouflage preferences atomically on Panic Wipe!
 */
object AppCamouflageManager {
    internal const val PREFS_NAME = "ui_display_prefs"
    private const val KEY_MODE = "display_mode"
    private const val KEY_CALC_TRIGGER_ENC = "c_cfg_v2"
    private const val KEY_NOTES_TRIGGER_ENC = "n_cfg_v2"
    private const val KEY_CALC_TRIGGER_LEGACY = "calc_trigger"
    private const val KEY_NOTES_TRIGGER_LEGACY = "notes_trigger"
    private const val KEY_DECOY_NOTES = "decoy_notes_json"

    const val DEFAULT_CALC_TRIGGER = "1337*42="
    const val DEFAULT_NOTES_TRIGGER = "#shadow-open"

    fun currentMode(context: Context): CamouflageMode {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MODE, CamouflageMode.SHADOW.name)
        return runCatching { CamouflageMode.valueOf(raw ?: CamouflageMode.SHADOW.name) }
            .getOrDefault(CamouflageMode.SHADOW)
    }

    private fun readEncryptedTrigger(context: Context, encKey: String, legacyKey: String, fallback: String): String {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val encB64 = prefs.getString(encKey, null)
        if (!encB64.isNullOrBlank()) {
            val decoded = runCatching { android.util.Base64.decode(encB64, android.util.Base64.NO_WRAP) }.getOrNull()
            val plain = decoded?.let { HardwareKeystore.openLocalConfigBytes(it) }
            if (plain != null && plain.isNotEmpty()) {
                val str = String(plain, Charsets.UTF_8)
                plain.fill(0)
                return str.takeIf { it.isNotBlank() } ?: fallback
            }
        }
        // Migrate & scrub any legacy plaintext trigger from SharedPreferences!
        val legacy = prefs.getString(legacyKey, null)?.takeIf { it.isNotBlank() }
        if (legacy != null) {
            writeEncryptedTrigger(context, encKey, legacyKey, legacy)
            return legacy
        }
        return fallback
    }

    private fun writeEncryptedTrigger(context: Context, encKey: String, legacyKey: String, value: String) {
        val plain = value.toByteArray(Charsets.UTF_8)
        val sealed = HardwareKeystore.sealLocalConfigBytes(plain)
        plain.fill(0)
        // Preserve legacyKey if HardwareKeystore sealing transiently fails so user trigger is never lost!
        if (sealed != null) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
                remove(legacyKey)
                putString(encKey, android.util.Base64.encodeToString(sealed, android.util.Base64.NO_WRAP))
            }
        }
    }

    fun getCalcTrigger(context: Context): String =
        readEncryptedTrigger(context, KEY_CALC_TRIGGER_ENC, KEY_CALC_TRIGGER_LEGACY, DEFAULT_CALC_TRIGGER)

    fun getNotesTrigger(context: Context): String =
        readEncryptedTrigger(context, KEY_NOTES_TRIGGER_ENC, KEY_NOTES_TRIGGER_LEGACY, DEFAULT_NOTES_TRIGGER)

    fun saveCustomTriggers(context: Context, calcFormula: String, notesTrigger: String) {
        val cleanCalc = calcFormula.trim().let { if (it.endsWith("=")) it else "$it=" }
        val cleanNotes = notesTrigger.trim()
        if (cleanCalc.length >= 4) {
            writeEncryptedTrigger(context, KEY_CALC_TRIGGER_ENC, KEY_CALC_TRIGGER_LEGACY, cleanCalc)
        }
        if (cleanNotes.length >= 4) {
            writeEncryptedTrigger(context, KEY_NOTES_TRIGGER_ENC, KEY_NOTES_TRIGGER_LEGACY, cleanNotes)
        }
    }

    fun loadDecoyNotes(context: Context): List<String> {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_DECOY_NOTES, null)
        if (raw.isNullOrBlank()) {
            return listOf(
                trEnNow(
                    "Market Listesi: Ekmek, süt, zeytin, yumurta",
                    "Grocery List: Bread, milk, olives, eggs"
                ),
                trEnNow(
                    "Hafta sonu okunacak kitaplar listesi",
                    "Weekend reading list"
                )
            )
        }
        return runCatching {
            val arr = JSONArray(raw)
            List(arr.length()) { arr.optString(it) }.filter { it.isNotBlank() }
        }.getOrDefault(emptyList())
    }

    fun saveDecoyNotes(context: Context, notes: List<String>) {
        val arr = JSONArray()
        notes.take(50).forEach { arr.put(it) }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
            putString(KEY_DECOY_NOTES, arr.toString())
        }
    }

    fun applyCamouflage(context: Context, mode: CamouflageMode) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
            putString(KEY_MODE, mode.name)
        }

        val pm = context.packageManager
        // CRITICAL ORDERING: Enable the NEW launcher alias FIRST so there is never a window with 0 active launchers!
        val enabledOk = runCatching {
            pm.setComponentEnabledSetting(
                ComponentName(context.packageName, mode.aliasClass),
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                PackageManager.DONT_KILL_APP
            )
        }.isSuccess
        if (!enabledOk) return

        CamouflageMode.entries.filter { it != mode }.forEach { entry ->
            runBestEffort {
                pm.setComponentEnabledSetting(
                    ComponentName(context.packageName, entry.aliasClass),
                    PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP
                )
            }
        }
    }

    fun wipeCamouflagePrefsOnPanic(context: Context) {
        runBestEffort {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit(commit = true) {
                clear()
            }
        }
        runBestEffort { context.deleteSharedPreferences(PREFS_NAME) }
    }

    /**
     * Restore default launcher alias WITHOUT writing any SharedPreferences file back to disk.
     * MUST be called LAST during Panic Wipe because Android 14+ may terminate the process as soon
     * as the currently active disguised activity-alias (`CalculatorLauncher`/`NotesLauncher`) is disabled!
     */
    fun restoreDefaultLauncherAliasOnPanic(context: Context) {
        val pm = context.packageManager
        runBestEffort {
            pm.setComponentEnabledSetting(
                ComponentName(context.packageName, CamouflageMode.SHADOW.aliasClass),
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                PackageManager.DONT_KILL_APP
            )
        }
        CamouflageMode.entries.filter { it != CamouflageMode.SHADOW }.forEach { entry ->
            runBestEffort {
                pm.setComponentEnabledSetting(
                    ComponentName(context.packageName, entry.aliasClass),
                    PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP
                )
            }
        }
    }
}
