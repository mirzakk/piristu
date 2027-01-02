package org.shadow.app.security

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.edit
import org.json.JSONArray
import org.json.JSONObject
import org.shadow.app.runBestEffort
import org.shadow.app.ui.trEnNow
import java.security.MessageDigest
import java.util.UUID

enum class CamouflageMode(
    private val trLabel: String,
    private val enLabel: String,
    val wireCode: String,
    val aliasClass: String,
) {
    SHADOW(
        trLabel = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "Kasa" else "Piristu",
        enLabel = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "Vault" else "Piristu",
        wireCode = "0",
        aliasClass = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "com.localtools.core.MainHostActivity" else "org.shadow.app.alias.ShadowLauncher",
    ),
    CALCULATOR(
        trLabel = "Hesap Makinesi",
        enLabel = "Calculator",
        wireCode = "1",
        aliasClass = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "com.localtools.core.MainHostActivity" else "org.shadow.app.alias.CalculatorLauncher",
    ),
    NOTES(
        trLabel = "Notlar",
        enLabel = "Notes",
        wireCode = "2",
        aliasClass = if (org.shadow.app.BuildConfig.IS_CHAMELEON) "com.localtools.core.MainHostActivity" else "org.shadow.app.alias.NotesLauncher",
    );

    val label: String
        get() = trEnNow(trLabel, enLabel)

    companion object {
        /** R8-safe parser avoiding `Enum.valueOf()` reflection so Chameleon builds need zero `-keep` rules! */
        fun fromCode(raw: String?): CamouflageMode = when (raw?.trim()?.uppercase()) {
            "1", "CALCULATOR" -> CALCULATOR
            "2", "NOTES" -> NOTES
            else -> SHADOW
        }
    }
}

/**
 * Structured Notes camouflage secret key requiring BOTH exact Title AND exact Body match.
 */
data class NotesCamouflageKey(
    val title: String,
    val body: String,
)

/**
 * Realistic persistent local Decoy Note entry (Title + Body + Timestamp).
 * Stored locally for border-search realism and shredded atomically on Panic Wipe.
 */
data class DecoyNote(
    val id: String = UUID.randomUUID().toString(),
    val title: String,
    val body: String,
    val updatedAtMillis: Long = System.currentTimeMillis(),
)

/**
 * Physical border-search camouflage (`PRT-18`):
 * - Switches launcher alias between Piristu, working Calculator, and working Notes,
 *   ALWAYS enabling the target alias BEFORE disabling prior aliases so the launcher never kills the app.
 * - Persists user-enrolled secret triggers encrypted under Android HardwareKeystore (ZERO plaintext on disk!).
 * - Supports BOTH exact multi-step Calculator operation chains (`25+15=*2=`) AND structured Notes
 *   Title + Body keys (`v2:{"t":"...","b":"..."}`) verified in constant time via `MessageDigest.isEqual`.
 * - Wipes all camouflage preferences and decoy notes atomically on Panic Wipe.
 */
object AppCamouflageManager {
    internal const val PREFS_NAME = "ui_display_prefs"
    private const val KEY_MODE = "display_mode"
    private const val KEY_CALC_TRIGGER_ENC = "c_cfg_v2"
    private const val KEY_NOTES_TRIGGER_ENC = "n_cfg_v2"
    private const val KEY_CALC_TRIGGER_LEGACY = "calc_trigger"
    private const val KEY_NOTES_TRIGGER_LEGACY = "notes_trigger"
    private const val KEY_CALC_CUSTOM_SET = "c_custom_enrolled"
    private const val KEY_NOTES_CUSTOM_SET = "n_custom_enrolled"
    private const val KEY_PENDING_ALIAS_CLEANUP = "pending_alias_cleanup"
    private const val KEY_DECOY_NOTES = "decoy_notes_json"

    const val DEFAULT_CALC_TRIGGER = "1337*42="
    const val DEFAULT_NOTES_TRIGGER = "#open-vault-42"
    private val LEGACY_NOTES_TRIGGER_XOR = intArrayOf(
        0x79, 0x29, 0x32, 0x3B, 0x3E, 0x35, 0x2D, 0x77, 0x35, 0x2A, 0x3F, 0x34,
    )
    internal fun legacyNotesTrigger(): String =
        String(CharArray(LEGACY_NOTES_TRIGGER_XOR.size) { i -> (LEGACY_NOTES_TRIGGER_XOR[i] xor 0x5A).toChar() })
    internal fun normalizeNotesTriggerForSave(rawNotes: String): String {
        val trimmed = rawNotes.trim()
        return if (constantTimeEquals(trimmed, legacyNotesTrigger())) {
            DEFAULT_NOTES_TRIGGER
        } else {
            trimmed
        }
    }
    private const val NOTES_V2_PREFIX = "v2:"

    fun currentMode(context: Context): CamouflageMode {
        // Chameleon zero-brand APKs are permanently locked into their single neutral utility disguise!
        if (StealthStorageConfig.isChameleonBuild) {
            return StealthStorageConfig.defaultChameleonCamouflageMode()
        }
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MODE, CamouflageMode.SHADOW.wireCode)
        return CamouflageMode.fromCode(raw)
    }

    fun isCalcCustomConfigured(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_CALC_CUSTOM_SET, false)

    fun isNotesCustomConfigured(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_NOTES_CUSTOM_SET, false)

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

    private fun writeEncryptedTrigger(
        context: Context,
        encKey: String,
        legacyKey: String,
        value: String,
        customFlagKey: String? = null,
    ) {
        val plain = value.toByteArray(Charsets.UTF_8)
        val sealed = HardwareKeystore.sealLocalConfigBytes(plain)
        plain.fill(0)
        // Preserve legacyKey only if HardwareKeystore sealing transiently fails so user trigger is never lost!
        if (sealed != null) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
                remove(legacyKey)
                putString(encKey, android.util.Base64.encodeToString(sealed, android.util.Base64.NO_WRAP))
                if (customFlagKey != null) {
                    putBoolean(customFlagKey, true)
                }
            }
        }
    }

    /** Encode structured Notes Title + Body trigger in backward-compatible `v2:` JSON wire format. */
    fun encodeNotesKey(title: String, body: String): String {
        val obj = JSONObject()
        obj.put("t", title.trim())
        obj.put("b", body.trim())
        return NOTES_V2_PREFIX + obj.toString()
    }

    /** Parse structured `v2:` Notes Title + Body trigger; returns `null` for legacy single-phrase strings. */
    fun parseNotesKey(raw: String): NotesCamouflageKey? {
        val trimmed = raw.trim()
        if (!trimmed.startsWith(NOTES_V2_PREFIX)) return null
        return runCatching {
            val obj = JSONObject(trimmed.removePrefix(NOTES_V2_PREFIX))
            val t = obj.optString("t", "").trim()
            val b = obj.optString("b", "").trim()
            if (t.isNotEmpty() && b.isNotEmpty()) NotesCamouflageKey(t, b) else null
        }.getOrNull()
    }

    fun getCalcTrigger(context: Context): String =
        readEncryptedTrigger(context, KEY_CALC_TRIGGER_ENC, KEY_CALC_TRIGGER_LEGACY, DEFAULT_CALC_TRIGGER)

    fun getNotesTrigger(context: Context): String =
        readEncryptedTrigger(context, KEY_NOTES_TRIGGER_ENC, KEY_NOTES_TRIGGER_LEGACY, DEFAULT_NOTES_TRIGGER)

    fun getNotesTriggerKey(context: Context): NotesCamouflageKey? =
        parseNotesKey(getNotesTrigger(context))

    fun saveCalcTrigger(context: Context, calcSequence: String) {
        val cleanCalc = calcSequence.trim().replace(" ", "").let { if (it.endsWith("=")) it else "$it=" }
        if (cleanCalc.length >= 4) {
            writeEncryptedTrigger(
                context,
                KEY_CALC_TRIGGER_ENC,
                KEY_CALC_TRIGGER_LEGACY,
                cleanCalc,
                KEY_CALC_CUSTOM_SET,
            )
        }
    }

    fun saveNotesTrigger(context: Context, title: String, body: String) {
        val t = title.trim()
        val b = body.trim()
        if (t.length >= 2 && b.length >= 2) {
            writeEncryptedTrigger(
                context,
                KEY_NOTES_TRIGGER_ENC,
                KEY_NOTES_TRIGGER_LEGACY,
                encodeNotesKey(t, b),
                KEY_NOTES_CUSTOM_SET,
            )
        }
    }

    fun saveCustomTriggers(context: Context, calcFormula: String, notesTrigger: String) {
        val cleanCalc = calcFormula.trim().replace(" ", "").let { if (it.endsWith("=")) it else "$it=" }
        val cleanNotes = normalizeNotesTriggerForSave(notesTrigger)
        if (cleanCalc.length >= 4) {
            writeEncryptedTrigger(
                context,
                KEY_CALC_TRIGGER_ENC,
                KEY_CALC_TRIGGER_LEGACY,
                cleanCalc,
                if (cleanCalc != DEFAULT_CALC_TRIGGER) KEY_CALC_CUSTOM_SET else null,
            )
        }
        if (cleanNotes.length >= 3) {
            writeEncryptedTrigger(
                context,
                KEY_NOTES_TRIGGER_ENC,
                KEY_NOTES_TRIGGER_LEGACY,
                cleanNotes,
                if (cleanNotes != DEFAULT_NOTES_TRIGGER) KEY_NOTES_CUSTOM_SET else null,
            )
        }
    }

    internal fun constantTimeEquals(a: String, b: String): Boolean {
        val ba = a.toByteArray(Charsets.UTF_8)
        val bb = b.toByteArray(Charsets.UTF_8)
        val eq = MessageDigest.isEqual(ba, bb)
        ba.fill(0)
        bb.fill(0)
        return eq
    }

    /**
     * Pure constant-time Calculator operation sequence matcher.
     * Supports BOTH single-step (`48*12=`) AND chained multi-step (`10+5=*2=`) exact sequences,
     * even when preceded by earlier innocent calculations in the same session!
     */
    internal fun matchesCalcSequencePure(
        expectedSecret: String,
        currentExprWithEq: String,
        sessionKeystrokes: String,
    ): Boolean {
        val secret = expectedSecret.trim().replace(" ", "")
        if (secret.length < 4) return false
        val cleanCurrent = currentExprWithEq.trim().replace(" ", "")
        val cleanHistory = sessionKeystrokes.trim().replace(" ", "")
        if (constantTimeEquals(cleanCurrent, secret)) return true
        if (cleanHistory.length >= secret.length) {
            val tail = cleanHistory.substring(cleanHistory.length - secret.length)
            if (constantTimeEquals(tail, secret)) return true
        }
        return false
    }

    fun matchesCalcTrigger(
        context: Context,
        currentExprWithEq: String,
        sessionKeystrokes: String,
        overrideSecret: String? = null,
    ): Boolean {
        val secret = overrideSecret?.takeIf { it.isNotBlank() } ?: getCalcTrigger(context)
        return matchesCalcSequencePure(secret, currentExprWithEq, sessionKeystrokes)
    }

    /**
     * Pure constant-time Notes Title + Body matcher.
     * - For `v2:` structured triggers: BOTH Title AND Body MUST match identically!
     * - For legacy plain-string triggers (pre-v1.2.4 backups): matches Body or Title.
     */
    internal fun matchesNotesTriggerPure(
        rawSecret: String,
        candidateTitle: String,
        candidateBody: String,
    ): Boolean {
        val t = candidateTitle.trim()
        val b = candidateBody.trim()
        val structured = parseNotesKey(rawSecret)
        if (structured != null) {
            val titleMatch = constantTimeEquals(t, structured.title)
            val bodyMatch = constantTimeEquals(b, structured.body)
            return titleMatch && bodyMatch
        }
        val legacy = rawSecret.trim()
        if (legacy.length < 3) return false
        if (constantTimeEquals(b, legacy) || constantTimeEquals(t, legacy)) return true
        if (!StealthStorageConfig.isChameleonBuild && legacy == DEFAULT_NOTES_TRIGGER) {
            val leg = legacyNotesTrigger()
            return constantTimeEquals(b, leg) || constantTimeEquals(t, leg)
        }
        return false
    }

    fun matchesNotesTrigger(
        context: Context,
        candidateTitle: String,
        candidateBody: String,
        overrideKey: NotesCamouflageKey? = null,
        overrideRawTrigger: String? = null,
    ): Boolean {
        if (overrideKey != null) {
            val titleMatch = constantTimeEquals(candidateTitle.trim(), overrideKey.title.trim())
            val bodyMatch = constantTimeEquals(candidateBody.trim(), overrideKey.body.trim())
            return titleMatch && bodyMatch
        }
        val raw = overrideRawTrigger?.takeIf { it.isNotBlank() } ?: getNotesTrigger(context)
        return matchesNotesTriggerPure(raw, candidateTitle, candidateBody)
    }

    fun loadDecoyNotes(context: Context): List<DecoyNote> {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_DECOY_NOTES, null)
        if (raw.isNullOrBlank()) {
            val now = System.currentTimeMillis()
            return listOf(
                DecoyNote(
                    id = "seed-1",
                    title = trEnNow("Market Listesi", "Grocery List"),
                    body = trEnNow("Ekmek, süt, zeytin, yumurta", "Bread, milk, olives, eggs"),
                    updatedAtMillis = now - 86_400_000L,
                ),
                DecoyNote(
                    id = "seed-2",
                    title = trEnNow("Okuma Listesi", "Reading List"),
                    body = trEnNow("Hafta sonu okunacak kitaplar", "Books to finish this weekend"),
                    updatedAtMillis = now - 172_800_000L,
                ),
            )
        }
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i)
                    if (obj != null) {
                        val t = obj.optString("t", "").trim()
                        val b = obj.optString("b", "").trim()
                        if (t.isNotEmpty() || b.isNotEmpty()) {
                            add(
                                DecoyNote(
                                    id = obj.optString("id", UUID.randomUUID().toString()),
                                    title = t,
                                    body = b,
                                    updatedAtMillis = obj.optLong("ts", System.currentTimeMillis()),
                                )
                            )
                        }
                    } else {
                        // Graceful migration from legacy plain-string decoy note entries
                        val legacyStr = arr.optString(i, "").trim()
                        if (legacyStr.isNotEmpty()) {
                            val parts = legacyStr.split(":", limit = 2)
                            if (parts.size == 2) {
                                add(DecoyNote(title = parts[0].trim(), body = parts[1].trim()))
                            } else {
                                add(DecoyNote(title = trEnNow("Not", "Note"), body = legacyStr))
                            }
                        }
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    fun saveDecoyNotes(context: Context, notes: List<DecoyNote>) {
        val arr = JSONArray()
        notes.take(50).forEach { note ->
            val obj = JSONObject()
            obj.put("id", note.id)
            obj.put("t", note.title)
            obj.put("b", note.body)
            obj.put("ts", note.updatedAtMillis)
            arr.put(obj)
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
            putString(KEY_DECOY_NOTES, arr.toString())
        }
    }

    fun applyCamouflage(context: Context, mode: CamouflageMode) {
        if (StealthStorageConfig.isChameleonBuild) {
            // Single-activity Chameleon APK has NO secondary aliases to switch!
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
                putString(KEY_MODE, StealthStorageConfig.defaultChameleonCamouflageMode().wireCode)
                putBoolean(KEY_PENDING_ALIAS_CLEANUP, false)
            }
            return
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
            putString(KEY_MODE, mode.wireCode)
            putBoolean(KEY_PENDING_ALIAS_CLEANUP, true)
        }

        val pm = context.packageManager
        // CRITICAL ANDROID 13-15 FIX:
        // Enable the NEW launcher alias immediately, and DEFER disabling the old root launcher
        // alias until `MainActivity.onStop()` (`flushPendingAliasDisable`). Disabling the active
        // root activity-alias while foregrounded causes Android ActivityTaskManager to abruptly
        // close the task to the Home screen ~900ms later!
        runBestEffort {
            pm.setComponentEnabledSetting(
                ComponentName(context.packageName, mode.aliasClass),
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                PackageManager.DONT_KILL_APP
            )
        }
    }

    /**
     * Completes launcher alias cleanup safely once `MainActivity` is backgrounded (`onStop`),
     * ensuring ONLY the active `currentMode` launcher icon remains visible on the Home screen!
     */
    fun flushPendingAliasDisable(context: Context) {
        if (StealthStorageConfig.isChameleonBuild) return
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_PENDING_ALIAS_CLEANUP, false)) return
        val mode = currentMode(context)
        val pm = context.packageManager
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
        prefs.edit { putBoolean(KEY_PENDING_ALIAS_CLEANUP, false) }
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
        if (StealthStorageConfig.isChameleonBuild) return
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
