package org.shadow.app.bridge

import com.localtools.core.CoreEngine
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.ui.trEnNow

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.util.Arrays

data class UiConversation(
    val idHex: String,
    val title: String,
    val isGroup: Boolean,
    val isSavedMessages: Boolean,
    val contactIdHex: String? = null,
    val groupIdHex: String? = null,
    val lastPreview: String,
    val lastActivityUnix: Long = 0L,
    val draftText: String? = null,
    val unreadCount: Int,
    val pinned: Boolean,
    val archived: Boolean = false,
    val muted: Boolean = false,
    val disappearingSecs: Long? = null,
    val ephemeralRamOnly: Boolean = false,
)

data class UiMessage(
    val idHex: String,
    val senderIsSelf: Boolean,
    val senderName: String,
    val text: String,
    val kind: String, // "text" | "voice_note" | "file" | "image" | "poll" | "shared_contact" | "group_invite"
    val deliveryState: String = "sent",
    val voiceDurationMs: Int = 0,
    val voiceAnonymized: Boolean = false,
    val waveformPeaks: List<Int> = emptyList(),
    val filename: String? = null,
    val attachmentMime: String? = null,
    val attachmentSizeBytes: Long = 0L,
    val attachmentManifestJson: String? = null,
    val cdrVerified: Boolean = false,
    val pollOptions: List<String> = emptyList(),
    val pollMultiSelect: Boolean = false,
    val sharedContactName: String? = null,
    val sharedContactUri: String? = null,
    val groupInviteTitle: String? = null,
    val groupInviteUri: String? = null,
    val reactions: List<String> = emptyList(),
    val selfReactions: Set<String> = emptySet(),
    val replyToIdHex: String? = null,
    val replyPreview: String? = null,
    val edited: Boolean = false,
    val pinned: Boolean = false,
    val starred: Boolean = false,
    val createdAtUnix: Long = 0L,
    val timestampLabel: String = "",
)

data class UiInviteBundle(
    val uri: String,
    val offlineUri: String,
    val displayName: String,
    val expiresAtUnix: Long,
)

data class UiInvitePreview(
    val kind: String, // "contact" | "group"
    val format: String, // "compact" | "full"
    val displayName: String,
    val expiresAtUnix: Long,
    val isExpired: Boolean,
    val isSelf: Boolean,
)

data class UiContact(
    val idHex: String,
    val displayName: String,
    val bio: String = "",
    val localNotes: String = "",
    val favorite: Boolean = false,
    val verification: String, // "Unverified" | "QrNfcVerified" | "SmpVerified"
    val sasFingerprint: String,
    val blocked: Boolean = false,
    val quadHybridMcElieceVerified: Boolean = false,
)

data class UiSelfProfile(
    val displayName: String = if (StealthStorageConfig.isChameleonBuild) trEnNow("Kullanıcı", "User") else trEnNow("Piristu Kullanıcısı", "Piristu User"),
    val bio: String = trEnNow("Müsait", "Available"),
    val handle: String = "",
    val avatarColorSeed: Int = 0,
    val themeMode: String = "dark",
    val accentPalette: String = "ocean",
    val fontScale: Float = 1.0f,
    val expertModeEnabled: Boolean = false,
    val camouflageLauncherMode: String = "SHADOW",
    val defaultDisappearingSecs: Long? = null,
    val voiceAnonymizerDefault: Boolean = true,
    val hideNotificationPreviews: Boolean = true,
    val callVibrationEnabled: Boolean = true,
    val autoLockTimeoutSecs: Long = 60L,
    val languageCode: String = org.shadow.app.ui.defaultDeviceLang(),
    val usbWipeWhenLocked: Boolean = false,
    val deadmanInactivityTtlSecs: Long? = null,
    val voiceCodecMode: String = "codec2_700c",
    val useSecureKeyboardDefault: Boolean = true,
    val allowPlaintextMediaExport: Boolean = false,
    val globalZeroServerEnabled: Boolean = false,
    val globalNetProfile: String = "balanced",
    val globalPluggableTransport: String = "direct",
)

data class UiStorageStats(
    val conversationCount: Int = 0,
    val contactCount: Int = 0,
    val messageCount: Int = 0,
    val mediaItemCount: Int = 0,
    val activeStoryCount: Int = 0,
    val totalMediaBytes: Long = 0L,
)

data class UiStoryItem(
    val storyIdHex: String,
    val authorContactIdHex: String?,
    val authorName: String,
    val isSelf: Boolean,
    val text: String,
    val bgPalette: Int,
    val hasMedia: Boolean,
    val mediaManifestJson: String? = null,
    val createdAtUnix: Long,
    val expiresAtUnix: Long,
    val viewed: Boolean,
)

data class UiIncomingCall(
    val callIdHex: String,
    val contactIdHex: String,
)

data class UiSearchHit(
    val conversationIdHex: String,
    val messageIdHex: String,
)

data class UiLinkedDevice(
    val deviceIdHex: String,
    val deviceName: String,
    val linkedAtUnix: Long,
    val lastSyncSeq: Long,
)

data class UiRecoveryExport(
    val bundleB64: String,
    val sharesB64: List<String>,
    val thresholdK: Int,
    val totalN: Int,
)

data class UiChatFolder(
    val folderId: String,
    val title: String,
    val includeDms: Boolean,
    val includeGroups: Boolean,
    val unreadOnly: Boolean,
)

data class UiStarredMessage(
    val conversationIdHex: String,
    val conversationTitle: String,
    val message: UiMessage,
)

data class UiPollTally(
    val pollIdHex: String,
    val optionCounts: List<Int>,
    val totalVotes: Int,
    val selfSelected: List<Int>,
)

data class UiConversationMedia(
    val messageIdHex: String,
    val createdAtUnix: Long,
    val senderName: String,
    val kind: String, // "image" | "file" | "voice"
    val filename: String,
    val sizeBytes: Long,
    val manifestJson: String,
)

data class UiCallLog(
    val callIdHex: String,
    val contactIdHex: String,
    val outgoing: Boolean,
    val isPtt: Boolean,
    val status: String, // "Connected" | "Ended" | "Missed" | "Rejected" | "DialingOverMixnet"
    val voiceAnonymized: Boolean,
    val startedAtUnix: Long,
    val durationSecs: Long,
)

data class UiGroupMember(
    val leafIndex: Int,
    val displayName: String,
    val role: String,
)

data class UiGroupJoinLink(
    val tokenIdHex: String,
    val currentUses: Int,
    val maxUses: Int,
    val expiresAtUnix: Long,
    val revoked: Boolean,
)

data class UiGroupMetadata(
    val groupIdHex: String,
    val conversationIdHex: String,
    val title: String,
    val description: String,
    val epoch: Long,
    val members: List<UiGroupMember>,
    val bannedVerifyingKeysHex: List<String> = emptyList(),
    val joinLinks: List<UiGroupJoinLink> = emptyList(),
)

data class UiGlobalPlaneReport(
    val planeId: String,
    val displayName: String,
    val stateLabel: String,
    val isReady: Boolean,
    val circuitHops: Int,
    val rttMs: Int,
    val sharesSent: Long,
    val sharesReceived: Long,
    val circuitPurges: Long,
)

data class UiNetworkHud(
    val backend: String,
    val dpiMode: String,
    val activeHops: List<String>,
    val realPackets: Long,
    val coverPackets: Long,
    val delegateActive: Boolean,
    val blackoutDtnReady: Boolean,
    val nativeConnected: Boolean,
    val realMixnetHops: Int = 0,
    val activePlanes: Int = 1,
    val pirOmrEnabled: Boolean = false,
    val quarantinedNodes: Int = 0,
    val estimatedRttMs: Int = 0,
)

data class UiOmegaDefenseStatus(
    val isolationRole: String,
    val tripleAeadCascade: String,
    val quadKemFamilies: List<String>,
    val healthyPlanes: List<String>,
    val attackedPlanes: List<String>,
    val stegoCarriers: List<String>,
    val enfAudioScrubberActive: Boolean,
    val canaryWatermarkShieldActive: Boolean,
    val rlweSingleServerPirReady: Boolean,
    val dcnetUnconditionalRingReady: Boolean,
    val totalOtpRemainingBytes: Long,
    val watermarksNeutralizedCount: Long,
    val timezoneFlatteningEnabled: Boolean = false,
    val timezoneFlattenerQueued: Long,
    val isLiveNetwork: Boolean = false,
    val configuredEndpoints: List<String> = emptyList(),
    val activeDpiMode: String = "AmneziaWg",
    val fivePlaneAontEnabled: Boolean = false,
    val verifiedDirectoryEpoch: Long = 0L,
    val verifiedTufVersion: Long = 0L,
    val dcnetRoundsCompleted: Long = 0L,
    val externalEntropyInjections: Long = 0L,
    val mcelieceCodeKemReady: Boolean = false,
    val realMixnetHops: Int = 0,
    val activePlanesCount: Int = 1,
)

data class LiveBoxEndpointConfig(
    val addr: String,
    val publicIdentityB64: String,
    val powBits: Int = 6,
)

data class LiveMixNodeEndpointConfig(
    val nodeId: String,
    val addr: String,
    val publicIdentityB64: String,
    val asn: Int,
    val hostingOrg: String,
    val jurisdictionIso2: String,
)

data class UiMemlockStatus(
    val mlockallLocked: Boolean = false,
    val dumpableDisabled: Boolean = false,
    val lockedBytes: Long = 0L,
    val guardPagedSecrets: Long = 0L,
    val lockFailures: Long = 0L,
)

/**
 * FAIL-CLOSED Zero-Key-Leakage Kotlin <-> Rust (`libshadow_ffi.so`) JNI Bridge.
 *
 * ZERO-DEFECT PHASE 7 GUARANTEES:
 * 1. **Fail-Closed**: If `libshadow_ffi.so` is absent or JNI fails, ALWAYS returns explicit
 *    `{"status":"error","code":"NATIVE_UNAVAILABLE"}` — NEVER fakes `{"status":"ok"}`!
 * 2. **Zero-String-Leak PIN Handling**: `initializeVaultChars` & `unlockVaultChars` convert
 *    `CharArray -> ByteArray`, call `nativeInitializeVaultBytes` / `nativeUnlockVaultBytes`,
 *    and immediately wipe BOTH the `CharArray` and `ByteArray` in `finally`!
 */
object ShadowCoreBridge {
    fun ensureLoaded(): Boolean = CoreEngine.ensureLoaded()

    fun registerHardwareKeyDestructor(callback: Runnable): Boolean {
        if (!ensureLoaded()) return false
        return runCatching { CoreEngine.nativeRegisterHardwareKeyDestructor(callback) }.getOrDefault(false)
    }

    fun runNativeIntegrityAuditJson(): JSONObject {
        if (!ensureLoaded()) return JSONObject()
        return runCatching { JSONObject(CoreEngine.nativeRunIntegrityAuditJson()) }.getOrDefault(JSONObject())
    }

    private fun shortArrayToJsonArray(samples: ShortArray): JSONArray {
        val arr = JSONArray()
        for (i in samples.indices) {
            arr.put(samples[i].toInt())
        }
        return arr
    }

    private fun failClosedError(code: String, msg: String): JSONObject =
        JSONObject()
            .put("status", "error")
            .put("code", code)
            .put("message", msg)

    private fun charsToUtf8Bytes(chars: CharArray): ByteArray {
        val bb: ByteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars))
        val out = ByteArray(bb.remaining())
        bb.get(out)
        if (bb.hasArray()) Arrays.fill(bb.array(), 0.toByte())
        return out
    }

    fun dispatchRaw(command: JSONObject): JSONObject {
        val cmdName = command.optString("cmd", "unknown")
        if (!ensureLoaded()) {
            org.shadow.app.security.ShadowDebugTrace.jni(cmdName, 0L, "error", "NATIVE_UNAVAILABLE")
            return failClosedError(
                "NATIVE_UNAVAILABLE",
                "Native core library is not loaded — refusing fail-open execution!"
            )
        }
        val t0 = android.os.SystemClock.elapsedRealtime()
        return runCatching {
            val resp = JSONObject(CoreEngine.nativeDispatchJson(command.toString()))
            val dt = android.os.SystemClock.elapsedRealtime() - t0
            val status = resp.optString("status", "unknown")
            val code = if (status == "ok") "" else resp.optString("code", "ERR")
            org.shadow.app.security.ShadowDebugTrace.jni(cmdName, dt, status, code)
            if (org.shadow.app.BuildConfig.DEBUG && status == "error") {
                android.util.Log.w(
                    "ShadowCoreBridge",
                    "cmd=$cmdName error=$code: ${resp.optString("message")}",
                )
            }
            resp
        }.getOrElse { ex ->
            val dt = android.os.SystemClock.elapsedRealtime() - t0
            org.shadow.app.security.ShadowDebugTrace.jni(cmdName, dt, "error", "JNI_EXCEPTION")
            failClosedError("JNI_EXCEPTION", ex.message ?: "JNI dispatch failure")
        }
    }

    fun initializeVaultChars(
        vaultDir: String,
        realPin: CharArray,
        duressPin: CharArray?,
        panicPin: CharArray?,
        hardwarePepper: ByteArray,
        fastKdfDev: Boolean = false,
    ): JSONObject {
        if (!ensureLoaded()) {
            Arrays.fill(realPin, '\u0000')
            duressPin?.let { Arrays.fill(it, '\u0000') }
            panicPin?.let { Arrays.fill(it, '\u0000') }
            Arrays.fill(hardwarePepper, 0.toByte())
            return failClosedError("NATIVE_UNAVAILABLE", "Native Rust core not loaded")
        }
        val realBytes = charsToUtf8Bytes(realPin)
        val duressBytes = duressPin?.takeIf { it.isNotEmpty() }?.let { charsToUtf8Bytes(it) }
        val panicBytes = panicPin?.takeIf { it.isNotEmpty() }?.let { charsToUtf8Bytes(it) }
        return try {
            JSONObject(
                CoreEngine.nativeInitializeVaultBytes(
                    vaultDir,
                    realBytes,
                    duressBytes ?: ByteArray(0),
                    panicBytes ?: ByteArray(0),
                    hardwarePepper,
                    fastKdfDev
                )
            )
        } catch (ex: Throwable) {
            failClosedError("JNI_EXCEPTION", ex.message ?: "initialize failed")
        } finally {
            Arrays.fill(realPin, '\u0000')
            duressPin?.let { Arrays.fill(it, '\u0000') }
            panicPin?.let { Arrays.fill(it, '\u0000') }
            Arrays.fill(realBytes, 0.toByte())
            duressBytes?.let { Arrays.fill(it, 0.toByte()) }
            panicBytes?.let { Arrays.fill(it, 0.toByte()) }
            Arrays.fill(hardwarePepper, 0.toByte())
        }
    }

    fun unlockVaultChars(
        vaultDir: String,
        pin: CharArray,
        hardwarePepper: ByteArray,
        fastKdfDev: Boolean = false,
    ): JSONObject {
        if (!ensureLoaded()) {
            Arrays.fill(pin, '\u0000')
            Arrays.fill(hardwarePepper, 0.toByte())
            return failClosedError("NATIVE_UNAVAILABLE", "Native Rust core not loaded")
        }
        val pinBytes = charsToUtf8Bytes(pin)
        return try {
            JSONObject(CoreEngine.nativeUnlockVaultBytes(vaultDir, pinBytes, hardwarePepper, fastKdfDev))
        } catch (ex: Throwable) {
            failClosedError("JNI_EXCEPTION", ex.message ?: "unlock failed")
        } finally {
            Arrays.fill(pin, '\u0000')
            Arrays.fill(pinBytes, 0.toByte())
            Arrays.fill(hardwarePepper, 0.toByte())
        }
    }

    fun initializeVault3SlotsChars(
        vaultDir: String,
        realPin: CharArray,
        duressPin: CharArray?,
        hiddenPin: CharArray?,
        panicPin: CharArray?,
        hardwarePepper: ByteArray,
        fido2Secret: ByteArray? = null,
        deadmanTtlSecs: Long = 0L,
        fastKdfDev: Boolean = false,
    ): JSONObject {
        if (!ensureLoaded()) {
            Arrays.fill(realPin, '\u0000')
            duressPin?.let { Arrays.fill(it, '\u0000') }
            hiddenPin?.let { Arrays.fill(it, '\u0000') }
            panicPin?.let { Arrays.fill(it, '\u0000') }
            Arrays.fill(hardwarePepper, 0.toByte())
            fido2Secret?.let { Arrays.fill(it, 0.toByte()) }
            return failClosedError("NATIVE_UNAVAILABLE", "Native Rust core not loaded")
        }
        val realBytes = charsToUtf8Bytes(realPin)
        val duressBytes = duressPin?.takeIf { it.isNotEmpty() }?.let { charsToUtf8Bytes(it) }
        val hiddenBytes = hiddenPin?.takeIf { it.isNotEmpty() }?.let { charsToUtf8Bytes(it) }
        val panicBytes = panicPin?.takeIf { it.isNotEmpty() }?.let { charsToUtf8Bytes(it) }
        return try {
            JSONObject(
                CoreEngine.nativeInitializeVault3SlotsBytes(
                    vaultDir,
                    realBytes,
                    duressBytes ?: ByteArray(0),
                    hiddenBytes ?: ByteArray(0),
                    panicBytes ?: ByteArray(0),
                    hardwarePepper,
                    fido2Secret ?: ByteArray(0),
                    deadmanTtlSecs,
                    fastKdfDev,
                )
            )
        } catch (ex: Throwable) {
            failClosedError("JNI_EXCEPTION", ex.message ?: "initialize 3-slot failed")
        } finally {
            Arrays.fill(realPin, '\u0000')
            duressPin?.let { Arrays.fill(it, '\u0000') }
            hiddenPin?.let { Arrays.fill(it, '\u0000') }
            panicPin?.let { Arrays.fill(it, '\u0000') }
            Arrays.fill(realBytes, 0.toByte())
            duressBytes?.let { Arrays.fill(it, 0.toByte()) }
            hiddenBytes?.let { Arrays.fill(it, 0.toByte()) }
            panicBytes?.let { Arrays.fill(it, 0.toByte()) }
            Arrays.fill(hardwarePepper, 0.toByte())
            fido2Secret?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun unlockVaultWithFido2Chars(
        vaultDir: String,
        pin: CharArray,
        hardwarePepper: ByteArray,
        fido2Secret: ByteArray?,
        fastKdfDev: Boolean = false,
    ): JSONObject {
        if (!ensureLoaded()) {
            Arrays.fill(pin, '\u0000')
            Arrays.fill(hardwarePepper, 0.toByte())
            fido2Secret?.let { Arrays.fill(it, 0.toByte()) }
            return failClosedError("NATIVE_UNAVAILABLE", "Native Rust core not loaded")
        }
        val pinBytes = charsToUtf8Bytes(pin)
        return try {
            val raw = if (fido2Secret != null && fido2Secret.isNotEmpty()) {
                CoreEngine.nativeUnlockVaultWithFido2Bytes(vaultDir, pinBytes, hardwarePepper, fido2Secret, fastKdfDev)
            } else {
                CoreEngine.nativeUnlockVaultBytes(vaultDir, pinBytes, hardwarePepper, fastKdfDev)
            }
            JSONObject(raw)
        } catch (ex: Throwable) {
            failClosedError("JNI_EXCEPTION", ex.message ?: "unlock failed")
        } finally {
            Arrays.fill(pin, '\u0000')
            Arrays.fill(pinBytes, 0.toByte())
            Arrays.fill(hardwarePepper, 0.toByte())
            fido2Secret?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun lockAndZeroizeNative() {
        dispatchRaw(JSONObject().put("cmd", "lock_and_zeroize"))
    }

    fun emergencyPanicWipeNative() {
        dispatchRaw(JSONObject().put("cmd", "panic_wipe_now"))
    }

    fun triggerLockedPanicWipe(vaultDir: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "trigger_locked_panic_wipe").put("vault_dir", vaultDir))

    fun getMemlockStatus(): UiMemlockStatus {
        val resp = dispatchRaw(JSONObject().put("cmd", "get_memlock_status"))
        val d = resp.optJSONObject("data") ?: return UiMemlockStatus()
        return UiMemlockStatus(
            mlockallLocked = d.optBoolean(
                "mlockall_locked",
                d.optBoolean("per_secret_mlock_active", d.optLong("currently_locked_pages", 0L) > 0L)
            ),
            dumpableDisabled = d.optBoolean("dumpable_disabled", d.optBoolean("process_hardened", false)),
            lockedBytes = d.optLong("locked_bytes", 0L),
            guardPagedSecrets = d.optLong("guard_paged_secrets", 0L),
            lockFailures = d.optLong("lock_failures", 0L),
        )
    }

    fun armLockedSpooler(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "arm_locked_spooler"))

    fun runLockedSpoolerTick(spoolPath: String?): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "run_locked_spooler_tick")
                .put("spool_path", spoolPath ?: JSONObject.NULL)
        )

    fun drainLockedSpooler(spoolPath: String?): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "drain_locked_spooler")
                .put("spool_path", spoolPath ?: JSONObject.NULL)
        )

    fun setCamouflageTriggers(unlockCode: String, notesTrigger: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_camouflage_triggers")
                .put("unlock_code", unlockCode)
                .put("notes_trigger", notesTrigger)
        )

    fun setUsbWipeWhenLocked(enabled: Boolean): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "set_usb_wipe_when_locked").put("enabled", enabled))

    fun setDeadmanInactivityTtl(ttlSecs: Long?): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_deadman_inactivity_ttl")
                .put("ttl_secs", ttlSecs ?: JSONObject.NULL)
        )

    fun fetchAndVerifyConsensusDirectory(
        authoritiesB64: List<String>,
        quorum: Int,
        mixnodeIndex: Int = 0,
    ): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "fetch_and_verify_consensus_directory")
                .put("authorities_b64", JSONArray(authoritiesB64))
                .put("quorum", quorum)
                .put("mixnode_index", mixnodeIndex)
        )

    fun setDisplayName(name: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "set_display_name").put("name", name))

    fun listConversations(): List<UiConversation> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_conversations"))
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val idHex = byteArrayJsonToHex(obj.opt("id"))
                val kindObj = obj.optJSONObject("kind")
                val kindStr = obj.optString("kind")
                val isSaved = kindStr == "SavedMessages"
                val dmObj = kindObj?.optJSONObject("DirectMessage")
                val grpObj = kindObj?.optJSONObject("Group")
                add(
                    UiConversation(
                        idHex = idHex,
                        title = obj.optString("title", trEnNow("Sohbet", "Chat")),
                        isGroup = grpObj != null,
                        isSavedMessages = isSaved,
                        contactIdHex = dmObj?.let { byteArrayJsonToHex(it.opt("contact_id")) },
                        groupIdHex = grpObj?.let { byteArrayJsonToHex(it.opt("group_id")) },
                        lastPreview = obj.optString("last_preview", ""),
                        lastActivityUnix = obj.optLong("last_activity_unix", 0L),
                        draftText = obj.optString("draft_text").takeIf { it.isNotBlank() && it != "null" },
                        unreadCount = obj.optInt("unread_count", 0),
                        pinned = obj.optBoolean("pinned", false),
                        archived = obj.optBoolean("archived", false),
                        muted = obj.optBoolean("muted", false),
                        disappearingSecs = if (obj.isNull("disappearing_ttl_secs")) null else obj.optLong("disappearing_ttl_secs"),
                        ephemeralRamOnly = obj.optBoolean("ephemeral_ram_only", false),
                    )
                )
            }
        }
    }

    fun loadMessages(convIdHex: String, offsetFromEnd: Int = 0, limit: Int = 50): List<UiMessage> {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "load_messages")
                .put("conversation_id_hex", convIdHex)
                .put("offset_from_end", offsetFromEnd)
                .put("limit", limit)
        )
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        val rawMsgs = buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(parseUiMessage(obj))
            }
        }
        val byId = rawMsgs.associateBy { it.idHex }
        return rawMsgs.map { m ->
            val targetId = m.replyToIdHex
            if (targetId != null && byId.containsKey(targetId)) {
                val orig = byId[targetId]!!
                val snippet = orig.text.ifBlank { orig.filename ?: trEnNow("Medya", "Media") }
                m.copy(replyPreview = "${orig.senderName}: $snippet")
            } else {
                m
            }
        }
    }

    private fun parseUiMessage(obj: JSONObject): UiMessage {
        val body = obj.optJSONObject("body")
        val textObj = body?.optJSONObject("Text")
        val voiceObj = body?.optJSONObject("VoiceNote")
        val fileObj = body?.optJSONObject("FileAttachment")
        val pollObj = body?.optJSONObject("Poll")
        val sharedContactObj = body?.optJSONObject("SharedContact")
        val groupInvObj = body?.optJSONObject("GroupInvite")
        val manifest = fileObj?.optJSONObject("manifest") ?: voiceObj?.optJSONObject("manifest")
        val mime = manifest?.optString("sanitized_mime", "") ?: ""
        val kind = when {
            voiceObj != null -> "voice_note"
            fileObj != null && mime.startsWith("image/") -> "image"
            fileObj != null -> "file"
            pollObj != null -> "poll"
            sharedContactObj != null -> "shared_contact"
            groupInvObj != null -> "group_invite"
            else -> "text"
        }
        val text = when {
            textObj != null -> textObj.optString("text", "")
            fileObj != null -> fileObj.optString("caption", "").takeIf { it != "null" } ?: ""
            pollObj != null -> pollObj.optString("question", "")
            else -> ""
        }
        val peaks = mutableListOf<Int>()
        val peaksArr = voiceObj?.optJSONArray("waveform_peaks_64")
        if (peaksArr != null) {
            for (p in 0 until peaksArr.length()) peaks.add(peaksArr.optInt(p, 0))
        }
        val pollOptions = mutableListOf<String>()
        val optsArr = pollObj?.optJSONArray("options")
        if (optsArr != null) {
            for (o in 0 until optsArr.length()) pollOptions.add(optsArr.optString(o, ""))
        }
        val reacts = mutableListOf<String>()
        val selfReacts = mutableSetOf<String>()
        val reactArr = obj.optJSONArray("reactions")
        if (reactArr != null) {
            for (r in 0 until reactArr.length()) {
                val rObj = reactArr.optJSONObject(r) ?: continue
                val emoji = rObj.optString("emoji").takeIf { it.isNotBlank() } ?: continue
                reacts.add(emoji)
                val tagHex = byteArrayJsonToHex(rObj.opt("sender_tag"))
                val isSelfTag = tagHex.isNotBlank() && tagHex.all { it == '0' }
                if (isSelfTag) selfReacts.add(emoji)
            }
        }
        val replyToRaw = textObj?.opt("reply_to")?.takeIf { it != JSONObject.NULL }
        val replyToHex = replyToRaw?.let { byteArrayJsonToHex(it) }?.takeIf { it.isNotBlank() }
        return UiMessage(
            idHex = byteArrayJsonToHex(obj.opt("id")),
            senderIsSelf = obj.optBoolean("sender_is_self", false),
            senderName = obj.optString("sender_display_tag", trEnNow("Kişi", "Contact")),
            text = text,
            kind = kind,
            deliveryState = obj.optString("delivery", "SentToMixnet"),
            voiceDurationMs = voiceObj?.optInt("duration_ms", 0) ?: 0,
            voiceAnonymized = voiceObj?.optBoolean("anonymized_voice", false) ?: false,
            waveformPeaks = peaks,
            filename = manifest?.optString("safe_filename"),
            attachmentMime = mime.takeIf { it.isNotBlank() },
            attachmentSizeBytes = manifest?.optLong("total_bytes", 0L) ?: 0L,
            attachmentManifestJson = manifest?.toString(),
            cdrVerified = manifest?.optBoolean("cdr_reconstructed", false) ?: false,
            pollOptions = pollOptions,
            pollMultiSelect = pollObj?.optBoolean("multi_select", false) ?: false,
            sharedContactName = sharedContactObj?.optString("display_name"),
            sharedContactUri = sharedContactObj?.optString("invite_uri"),
            groupInviteTitle = groupInvObj?.optString("group_title_preview"),
            groupInviteUri = groupInvObj?.optString("group_join_uri"),
            reactions = reacts,
            selfReactions = selfReacts,
            replyToIdHex = replyToHex,
            edited = !obj.isNull("edited_at_unix"),
            pinned = obj.optBoolean("pinned", false),
            starred = obj.optBoolean("starred", false),
            createdAtUnix = obj.optLong("created_at_unix", 0L),
            timestampLabel = "",
        )
    }

    fun listContacts(): List<UiContact> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_contacts"))
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    UiContact(
                        idHex = byteArrayJsonToHex(obj.opt("id")),
                        displayName = obj.optString("local_nickname").takeIf { it.isNotBlank() && it != "null" }
                            ?: obj.optString("display_name", trEnNow("Kullanıcı", "User")),
                        bio = obj.optString("bio", ""),
                        localNotes = obj.optString("local_notes", ""),
                        favorite = obj.optBoolean("favorite", false),
                        verification = obj.optString("verification", "Unverified"),
                        sasFingerprint = obj.optString("sas_fingerprint", ""),
                        blocked = obj.optBoolean("blocked", false),
                        quadHybridMcElieceVerified = obj.optBoolean("quad_hybrid_mceliece_verified", false),
                    )
                )
            }
        }
    }

    fun setContactBlocked(contactIdHex: String, blocked: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_contact_blocked")
                .put("contact_id_hex", contactIdHex)
                .put("blocked", blocked)
        )

    fun pollMixnetInbound(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "poll_mixnet_inbound"))

    fun sendText(convIdHex: String, text: String, replyToHex: String? = null): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "send_text")
                .put("conversation_id_hex", convIdHex)
                .put("text", text)
                .put("reply_to_hex", replyToHex)
        )

    fun editMessage(convIdHex: String, msgIdHex: String, newText: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "edit_message")
                .put("conversation_id_hex", convIdHex)
                .put("message_id_hex", msgIdHex)
                .put("new_text", newText)
        )

    fun sendReaction(convIdHex: String, msgIdHex: String, emoji: String, remove: Boolean = false): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "send_reaction")
                .put("conversation_id_hex", convIdHex)
                .put("message_id_hex", msgIdHex)
                .put("emoji", emoji)
                .put("remove", remove)
        )

    fun deleteMessage(convIdHex: String, msgIdHex: String, forEveryone: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "delete_message")
                .put("conversation_id_hex", convIdHex)
                .put("message_id_hex", msgIdHex)
                .put("for_everyone", forEveryone)
        )

    fun forwardMessage(srcConvHex: String, msgIdHex: String, targetConvHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "forward_message")
                .put("source_conversation_id_hex", srcConvHex)
                .put("message_id_hex", msgIdHex)
                .put("target_conversation_id_hex", targetConvHex)
        )

    fun setConversationFlags(
        convIdHex: String,
        pinned: Boolean? = null,
        archived: Boolean? = null,
        muted: Boolean? = null,
        ttlSecs: Long? = null,
        clearTtl: Boolean = false,
    ): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_conversation_flags")
                .put("conversation_id_hex", convIdHex)
                .apply {
                    if (pinned != null) put("pinned", pinned)
                    if (archived != null) put("archived", archived)
                    if (muted != null) put("muted", muted)
                    if (clearTtl) put("disappearing_ttl_secs", JSONObject.NULL)
                    else if (ttlSecs != null) put("disappearing_ttl_secs", ttlSecs)
                }
        )

    fun queueReadReceipt(convIdHex: String, msgIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "queue_read_receipt")
                .put("conversation_id_hex", convIdHex)
                .put("message_id_hex", msgIdHex)
        )

    fun sendVoiceNote(convIdHex: String, pcmSamples: ShortArray, anonymizeVoice: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "send_voice_note")
                .put("conversation_id_hex", convIdHex)
                .put("pcm_samples", shortArrayToJsonArray(pcmSamples))
                .put("anonymize_voice", anonymizeVoice)
        )

    fun sendFileAttachment(
        convIdHex: String,
        rawBytes: ByteArray,
        filename: String,
        caption: String?,
        uniform4096: Boolean = true,
    ): JSONObject {
        if (uniform4096 && ensureLoaded()) {
            return runCatching {
                JSONObject(
                    CoreEngine.nativeSendFileAttachmentBytes(
                        convIdHex,
                        rawBytes,
                        filename,
                        caption.orEmpty(),
                    )
                )
            }.getOrElse {
                failClosedError("JNI_EXCEPTION", it.message ?: "attachment upload failed")
            }
        }
        return dispatchRaw(
            JSONObject()
                .put("cmd", "send_file_attachment")
                .put("conversation_id_hex", convIdHex)
                .put("bytes_b64", Base64.encodeToString(rawBytes, Base64.NO_WRAP))
                .put("filename", filename)
                .put("caption", caption)
                .put("uniform_4096", uniform4096)
        )
    }

    /** Zero-Key-Leakage & Zero-String-Leak raw-byte attachment fetch by `(convIdHex, msgIdHex)`. */
    fun downloadAttachmentByMessageIdBytes(convIdHex: String, msgIdHex: String): ByteArray? {
        if (!ensureLoaded()) return null
        return runCatching {
            val raw = CoreEngine.nativeDownloadAttachmentByMessageIdBytes(convIdHex, msgIdHex)
            raw.takeIf { it.isNotEmpty() }
        }.getOrNull()
    }

    fun setConversationEphemeralRamOnly(convIdHex: String, enabled: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_conversation_ephemeral_ram_only")
                .put("conversation_id_hex", convIdHex)
                .put("enabled", enabled)
        )

    fun fetchContactAvatarOnDemand(contactIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "fetch_contact_avatar_on_demand")
                .put("contact_id_hex", contactIdHex)
        )

    fun fetchStoryMediaOnDemand(storyIdHex: String): ByteArray? {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "fetch_story_media_on_demand")
                .put("story_id_hex", storyIdHex)
        )
        if (resp.optString("status") != "ok") return null
        val b64 = resp.optJSONObject("data")?.optString("bytes_b64").orEmpty()
        if (b64.isBlank() || b64 == "null") return null
        return runCatching { Base64.decode(b64, Base64.DEFAULT) }.getOrNull()
    }

    fun banGroupMember(groupIdHex: String, targetLeafIndex: Int): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "ban_group_member")
                .put("group_id_hex", groupIdHex)
                .put("target_leaf_index", targetLeafIndex)
        )

    fun unbanGroupMember(groupIdHex: String, verifyingKeyHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "unban_group_member")
                .put("group_id_hex", groupIdHex)
                .put("verifying_key_hex", verifyingKeyHex)
        )

    fun createContactInvite(reuseExisting: Boolean = false): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "create_contact_invite")
                .put("reuse_existing", reuseExisting)
        )

    fun createContactInviteBundle(reuseExisting: Boolean = true): UiInviteBundle? {
        val resp = createContactInvite(reuseExisting = reuseExisting)
        if (resp.optString("status") != "ok") return null
        val d = resp.optJSONObject("data") ?: return null
        val uri = d.optString("uri", "")
        if (uri.isBlank()) return null
        return UiInviteBundle(
            uri = uri,
            offlineUri = d.optString("offline_uri", uri).ifBlank { uri },
            displayName = d.optString("display_name", ""),
            expiresAtUnix = d.optLong("expires_at_unix", 0L),
        )
    }

    fun inspectInviteUri(uri: String): UiInvitePreview? {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "inspect_invite_uri")
                .put("uri", uri)
        )
        if (resp.optString("status") != "ok") return null
        val d = resp.optJSONObject("data") ?: return null
        return UiInvitePreview(
            kind = d.optString("kind", ""),
            format = d.optString("format", ""),
            displayName = d.optString("display_name", ""),
            expiresAtUnix = d.optLong("expires_at_unix", 0L),
            isExpired = d.optBoolean("is_expired", false),
            isSelf = d.optBoolean("is_self", false),
        )
    }

    fun acceptContactInvite(uri: String, nickname: String?, qrVerified: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "accept_contact_invite")
                .put("uri", uri)
                .put("nickname", nickname)
                .put("qr_verified", qrVerified)
        )

    fun startSmp(contactIdHex: String, question: String, answer: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "start_smp")
                .put("contact_id_hex", contactIdHex)
                .put("question", question)
                .put("answer", answer)
        )

    fun respondSmp(contactIdHex: String, answer: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "respond_smp")
                .put("contact_id_hex", contactIdHex)
                .put("answer", answer)
        )

    fun createGroup(title: String, description: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "create_group")
                .put("title", title)
                .put("description", description)
        )

    fun getGroupMetadata(groupIdHex: String): UiGroupMetadata? {
        val resp = dispatchRaw(
            JSONObject().put("cmd", "get_group_metadata").put("group_id_hex", groupIdHex)
        )
        if (resp.optString("status") != "ok") return null
        val d = resp.optJSONObject("data") ?: return null
        val memArr = d.optJSONArray("members")
        val members = buildList {
            if (memArr != null) {
                for (i in 0 until memArr.length()) {
                    val m = memArr.optJSONObject(i) ?: continue
                    add(
                        UiGroupMember(
                            leafIndex = m.optInt("leaf_index", 0),
                            displayName = m.optString("display_name", trEnNow("Üye", "Member")),
                            role = m.optString("role", "Member"),
                        )
                    )
                }
            }
        }
        val bannedArr = d.optJSONArray("banned_verifying_keys")
        val bannedKeys = buildList {
            if (bannedArr != null) {
                for (i in 0 until bannedArr.length()) {
                    val h = byteArrayJsonToHex(bannedArr.opt(i))
                    if (h.length == 64) add(h)
                }
            }
        }
        val linksArr = d.optJSONArray("join_links")
        val joinLinks = buildList {
            if (linksArr != null) {
                for (i in 0 until linksArr.length()) {
                    val lo = linksArr.optJSONObject(i) ?: continue
                    val tid = byteArrayJsonToHex(lo.opt("token_id"))
                    if (tid.length == 32) {
                        add(
                            UiGroupJoinLink(
                                tokenIdHex = tid,
                                currentUses = lo.optInt("current_uses", 0),
                                maxUses = lo.optInt("max_uses", 0),
                                expiresAtUnix = lo.optLong("expires_at_unix", 0L),
                                revoked = lo.optBoolean("revoked", false),
                            )
                        )
                    }
                }
            }
        }
        return UiGroupMetadata(
            groupIdHex = byteArrayJsonToHex(d.opt("group_id")),
            conversationIdHex = byteArrayJsonToHex(d.opt("conversation_id")),
            title = d.optString("title", ""),
            description = d.optString("description", ""),
            epoch = d.optLong("epoch", 0L),
            members = members,
            bannedVerifyingKeysHex = bannedKeys,
            joinLinks = joinLinks,
        )
    }

    fun removeGroupMember(groupIdHex: String, targetLeafIndex: Int): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "remove_group_member")
                .put("group_id_hex", groupIdHex)
                .put("target_leaf_index", targetLeafIndex)
        )

    fun changeGroupMemberRole(groupIdHex: String, targetLeafIndex: Int, role: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "change_group_member_role")
                .put("group_id_hex", groupIdHex)
                .put("target_leaf_index", targetLeafIndex)
                .put("role", role)
        )

    fun startGroupPtt(groupIdHex: String, anonymizeVoice: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "start_group_ptt")
                .put("group_id_hex", groupIdHex)
                .put("anonymize_voice", anonymizeVoice)
        )

    fun sendGroupPttFrame(groupIdHex: String, pcmSamples: ShortArray?): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "send_group_ptt_frame")
                .put("group_id_hex", groupIdHex)
                .put("pcm_samples", pcmSamples?.let { shortArrayToJsonArray(it) })
        )

    fun pollGroupPttFrames(groupIdHex: String): List<Pair<String, ShortArray>> {
        val resp = dispatchRaw(
            JSONObject().put("cmd", "poll_group_ptt_frames").put("group_id_hex", groupIdHex)
        )
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONObject("data")?.optJSONArray("frames") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val vk = obj.optString("speaker_vk", "")
                val pcmArr = obj.optJSONArray("pcm_samples") ?: continue
                val samples = ShortArray(pcmArr.length()) { pcmArr.optInt(it, 0).toShort() }
                add(vk to samples)
            }
        }
    }

    fun leaveGroup(groupIdHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "leave_group").put("group_id_hex", groupIdHex))

    fun deleteConversation(convIdHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "delete_conversation").put("conversation_id_hex", convIdHex))

    fun deleteContact(contactIdHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "delete_contact").put("contact_id_hex", contactIdHex))

    fun createGroupJoinLink(
        groupIdHex: String,
        ttlSecs: Long,
        maxUses: Int,
        reuseExisting: Boolean = true,
    ): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "create_group_join_link")
                .put("group_id_hex", groupIdHex)
                .put("ttl_secs", ttlSecs)
                .put("max_uses", maxUses)
                .put("reuse_existing", reuseExisting)
        )

    fun createGroupJoinLinkBundle(
        groupIdHex: String,
        ttlSecs: Long,
        maxUses: Int,
        reuseExisting: Boolean = true,
    ): UiInviteBundle? {
        val resp = createGroupJoinLink(groupIdHex, ttlSecs, maxUses, reuseExisting)
        if (resp.optString("status") != "ok") return null
        val d = resp.optJSONObject("data") ?: return null
        val uri = d.optString("uri", "")
        if (uri.isBlank()) return null
        return UiInviteBundle(
            uri = uri,
            offlineUri = d.optString("offline_uri", uri).ifBlank { uri },
            displayName = d.optString("group_title", ""),
            expiresAtUnix = d.optLong("expires_at_unix", 0L),
        )
    }

    fun joinGroupViaLink(uri: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "join_group_via_link").put("uri", uri))

    fun startVoiceCall(contactIdHex: String, pttMode: Boolean, anonymizeVoice: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "start_voice_call")
                .put("contact_id_hex", contactIdHex)
                .put("ptt_mode", pttMode)
                .put("anonymize_voice", anonymizeVoice)
        )

    fun listIncomingCalls(): List<String> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_incoming_calls"))
        val arr = resp.optJSONObject("data")?.optJSONArray("incoming_call_ids") ?: return emptyList()
        return List(arr.length()) { arr.optString(it) }
    }

    fun listIncomingCallsDetailed(): List<UiIncomingCall> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_incoming_calls"))
        val arr = resp.optJSONObject("data")?.optJSONArray("incoming_calls") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val cid = o.optString("call_id", "")
                val contact = o.optString("contact_id", "")
                if (cid.isNotBlank()) add(UiIncomingCall(cid, contact))
            }
        }
    }

    fun setCallPttTransmitting(callIdHex: String, transmitting: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_call_ptt_transmitting")
                .put("call_id_hex", callIdHex)
                .put("transmitting", transmitting)
        )

    fun setCallAnonymizer(callIdHex: String, anonymizeVoice: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_call_anonymizer")
                .put("call_id_hex", callIdHex)
                .put("anonymize_voice", anonymizeVoice)
        )

    fun acceptIncomingCall(callIdHex: String, anonymizeVoice: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "accept_incoming_call")
                .put("call_id_hex", callIdHex)
                .put("anonymize_voice", anonymizeVoice)
        )

    fun rejectIncomingCall(callIdHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "reject_incoming_call").put("call_id_hex", callIdHex))

    fun sendCbrVoiceFrame(callIdHex: String, pcmSamples: ShortArray?): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "send_cbr_voice_frame")
                .put("call_id_hex", callIdHex)
                .put("pcm_samples", pcmSamples?.let { shortArrayToJsonArray(it) })
        )

    data class CbrPlayoutResult(
        val pcm: ShortArray?,
        val callEnded: Boolean,
    )

    fun pollCbrVoicePlayoutChecked(callIdHex: String): CbrPlayoutResult {
        val resp = dispatchRaw(
            JSONObject().put("cmd", "poll_cbr_voice_playout").put("call_id_hex", callIdHex)
        )
        if (resp.optString("status") == "error") {
            return CbrPlayoutResult(pcm = null, callEnded = true)
        }
        val arr = resp.optJSONObject("data")?.optJSONArray("pcm_samples")
            ?: return CbrPlayoutResult(pcm = null, callEnded = false)
        return CbrPlayoutResult(
            pcm = ShortArray(arr.length()) { arr.optInt(it, 0).toShort() },
            callEnded = false,
        )
    }

    fun pollCbrVoicePlayout(callIdHex: String): ShortArray? =
        pollCbrVoicePlayoutChecked(callIdHex).pcm

    fun hangupVoiceCall(callIdHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "hangup_voice_call").put("call_id_hex", callIdHex))

    fun searchMessages(query: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "search_messages").put("query", query))

    fun searchMessagesHits(query: String): List<UiSearchHit> {
        val resp = searchMessages(query)
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONObject("data")?.optJSONArray("hits") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                add(
                    UiSearchHit(
                        conversationIdHex = o.optString("conversation_id", ""),
                        messageIdHex = o.optString("message_id", ""),
                    )
                )
            }
        }
    }

    fun configureLiveNetworkFull(
        boxReplicas: List<LiveBoxEndpointConfig>,
        mixnodes: List<LiveMixNodeEndpointConfig> = emptyList(),
        delegateAddr: String? = null,
        delegatePubB64: String? = null,
        dpiMode: String = "amnezia",
        latencyProfile: String = "Terrestrial",
        enableDpiWrapper: Boolean = true,
        enableBackgroundCover: Boolean = true,
        enablePirOmr: Boolean = false,
    ): JSONObject {
        val replicas = JSONArray()
        for (b in boxReplicas) {
            replicas.put(
                JSONObject()
                    .put("addr", b.addr.trim())
                    .put("public_identity_b64", b.publicIdentityB64.trim())
                    .put("pow_bits", b.powBits.coerceIn(0, 20))
            )
        }
        val mixArr = JSONArray()
        for (m in mixnodes) {
            mixArr.put(
                JSONObject()
                    .put("node_id", m.nodeId.trim())
                    .put("addr", m.addr.trim())
                    .put("public_identity_b64", m.publicIdentityB64.trim())
                    .put("asn", m.asn)
                    .put("hosting_org", m.hostingOrg.trim())
                    .put("jurisdiction_iso2", m.jurisdictionIso2.trim().uppercase())
            )
        }
        val cmd = JSONObject()
            .put("cmd", "configure_live_network")
            .put("box_replicas", replicas)
            .put("mixnodes", mixArr)
            .put("dpi_mode", dpiMode)
            .put("latency_profile", latencyProfile)
            .put("enable_dpi_wrapper", enableDpiWrapper)
            .put("enable_background_cover", enableBackgroundCover)
            .put("enable_pir_omr", enablePirOmr)
        if (!delegateAddr.isNullOrBlank() && !delegatePubB64.isNullOrBlank()) {
            cmd.put(
                "delegate",
                JSONObject()
                    .put("addr", delegateAddr.trim())
                    .put("public_identity_b64", delegatePubB64.trim())
            )
        }
        return dispatchRaw(cmd)
    }

    fun configureLiveNetwork(
        boxAddr: String,
        boxPubB64: String,
        powBits: Int = 6,
        delegateAddr: String? = null,
        delegatePubB64: String? = null,
        dpiMode: String = "amnezia",
        enableDpiWrapper: Boolean = true,
        enableBackgroundCover: Boolean = true,
    ): JSONObject = configureLiveNetworkFull(
        boxReplicas = listOf(LiveBoxEndpointConfig(boxAddr, boxPubB64, powBits)),
        mixnodes = emptyList(),
        delegateAddr = delegateAddr,
        delegatePubB64 = delegatePubB64,
        dpiMode = dpiMode,
        enableDpiWrapper = enableDpiWrapper,
        enableBackgroundCover = enableBackgroundCover,
    )

    fun setDpiObfuscationMode(mode: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "set_dpi_obfuscation_mode").put("mode", mode))

    fun setFivePlaneAontSplit(enabled: Boolean): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "set_five_plane_aont_split").put("enabled", enabled))

    fun ingestAirGapQrDroplet(qrUri: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "ingest_air_gap_qr_droplet").put("qr_uri", qrUri))

    fun injectHardwareEntropy(bytes: ByteArray): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "inject_hardware_entropy")
                .put("entropy_b64", Base64.encodeToString(bytes, Base64.NO_WRAP))
        )

    fun runDcNetRound(memberCount: Int, speakerIndex: Int, message: String, roundId: Long): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "run_dc_net_round")
                .put("member_count", memberCount)
                .put("speaker_index", speakerIndex)
                .put("message", message)
                .put("round_id", roundId)
        )

    fun runQuadHybridMcElieceSelfCheck(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "run_quad_hybrid_mc_eliece_self_check"))

    fun linkSecondaryDevice(deviceName: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "link_secondary_device").put("device_name", deviceName))

    fun listLinkedDevices(): List<UiLinkedDevice> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_linked_devices"))
        val arr = resp.optJSONObject("data")?.optJSONArray("devices") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                add(
                    UiLinkedDevice(
                        deviceIdHex = o.optString("device_id_hex", ""),
                        deviceName = o.optString("device_name", trEnNow("Cihaz", "Device")),
                        linkedAtUnix = o.optLong("linked_at_unix", 0L),
                        lastSyncSeq = o.optLong("last_sync_seq", 0L),
                    )
                )
            }
        }
    }

    fun revokeLinkedDevice(deviceIdHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "revoke_linked_device").put("device_id_hex", deviceIdHex))

    fun exportDeviceMigrationRecovery(passphrase: String, thresholdK: Int = 2, totalN: Int = 3): UiRecoveryExport? {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "export_device_migration_recovery")
                .put("passphrase", passphrase)
                .put("threshold_k", thresholdK)
                .put("total_n", totalN)
                .put("fast_kdf_dev", false)
        )
        if (resp.optString("status") != "ok") return null
        val d = resp.optJSONObject("data") ?: return null
        val sharesArr = d.optJSONArray("shares_b64") ?: return null
        return UiRecoveryExport(
            bundleB64 = d.optString("bundle_b64", ""),
            sharesB64 = List(sharesArr.length()) { sharesArr.optString(it) },
            thresholdK = d.optInt("threshold_k", thresholdK),
            totalN = d.optInt("total_n", totalN),
        )
    }

    fun importFromRecoveryShares(bundleB64: String, sharesB64: List<String>): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "import_from_recovery_shares")
                .put("bundle_b64", bundleB64)
                .put("shares_b64", JSONArray(sharesB64))
                .put("fast_kdf_dev", false)
        )

    fun exportBackupShdw(passphrase: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "export_backup_shdw")
                .put("passphrase", passphrase)
                .put("fast_kdf_dev", false)
        )

    fun importBackupShdw(backupB64: String, passphrase: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "import_backup_shdw")
                .put("backup_b64", backupB64)
                .put("passphrase", passphrase)
                .put("fast_kdf_dev", false)
        )

    /** Zero-OOM 64 KiB streaming `.shdw` export via temporary vault file (`Y3`, `< 2 MB` RAM + 3-pass shred!). */
    fun exportBackupShdwStreaming(
        context: android.content.Context,
        destUri: android.net.Uri,
        passphrase: String,
    ): JSONObject {
        val dir = StealthStorageConfig.vaultDir(context).apply { mkdirs() }
        val tmp = java.io.File(dir, ".shdw_exp_${System.nanoTime()}.tmp")
        return try {
            val resp = dispatchRaw(
                JSONObject()
                    .put("cmd", "export_backup_shdw_to_path")
                    .put("path", tmp.absolutePath)
                    .put("passphrase", passphrase)
                    .put("fast_kdf_dev", false)
            )
            if (resp.optString("status") != "ok") return resp
            val copied = runCatching {
                context.contentResolver.openOutputStream(destUri)?.use { out ->
                    java.io.FileInputStream(tmp).use { ins ->
                        val buf = ByteArray(65_536)
                        try {
                            while (true) {
                                val n = ins.read(buf)
                                if (n <= 0) break
                                out.write(buf, 0, n)
                            }
                            out.flush()
                        } finally {
                            buf.fill(0)
                        }
                    }
                    true
                } ?: false
            }.getOrDefault(false)
            if (!copied) {
                JSONObject().put("status", "error").put("message", "Failed to stream .shdw backup to destination URI")
            } else {
                resp
            }
        } finally {
            shredTempFile3Pass(tmp)
        }
    }

    /** Zero-OOM 64 KiB streaming `.shdw` import via temporary vault file (`Y3`, `< 2 MB` RAM + 3-pass shred!). */
    fun importBackupShdwStreaming(
        context: android.content.Context,
        srcUri: android.net.Uri,
        passphrase: String,
    ): JSONObject {
        val dir = StealthStorageConfig.vaultDir(context).apply { mkdirs() }
        val tmp = java.io.File(dir, ".shdw_imp_${System.nanoTime()}.tmp")
        return try {
            val maxBytes = 512L * 1024L * 1024L
            val copied = runCatching {
                context.contentResolver.openInputStream(srcUri)?.use { ins ->
                    java.io.FileOutputStream(tmp).use { out ->
                        val buf = ByteArray(65_536)
                        var total = 0L
                        try {
                            while (true) {
                                val n = ins.read(buf)
                                if (n <= 0) break
                                total += n
                                if (total > maxBytes) return@use false
                                out.write(buf, 0, n)
                            }
                            out.flush()
                        } finally {
                            buf.fill(0)
                        }
                    }
                    true
                } ?: false
            }.getOrDefault(false)
            if (!copied) {
                return JSONObject().put("status", "error").put("message", "Could not read .shdw backup stream (or exceeds 512 MiB)")
            }
            dispatchRaw(
                JSONObject()
                    .put("cmd", "import_backup_shdw_from_path")
                    .put("path", tmp.absolutePath)
                    .put("passphrase", passphrase)
                    .put("fast_kdf_dev", false)
            )
        } finally {
            shredTempFile3Pass(tmp)
        }
    }

    private fun shredTempFile3Pass(file: java.io.File) {
        val _ignored = runCatching {
            if (!file.exists()) return
            val len = file.length()
            if (len > 0L) {
                val rng = java.security.SecureRandom()
                val buf = ByteArray(65_536)
                java.io.RandomAccessFile(file, "rws").use { raf ->
                    for (pass in 0 until 3) {
                        raf.seek(0L)
                        var rem = len
                        while (rem > 0L) {
                            val chunk = rem.coerceAtMost(buf.size.toLong()).toInt()
                            if (pass < 2) rng.nextBytes(buf) else buf.fill(0)
                            raf.write(buf, 0, chunk)
                            rem -= chunk
                        }
                    }
                }
                buf.fill(0)
            }
            file.delete()
        }
    }

    fun requestSessionResync(contactIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "request_session_resync")
                .put("contact_id_hex", contactIdHex)
        )

    fun prepareCompanionDeviceRegistration(deviceName: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "prepare_companion_device_registration")
                .put("device_name", deviceName)
        )

    fun registerAndBroadcastCompanionDevice(registrationB64: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "register_and_broadcast_companion_device")
                .put("registration_b64", registrationB64)
        )

    fun startGroupDcNetRound(
        groupIdHex: String,
        roundId: Long,
        anonymousMessage: String?,
    ): JSONObject {
        val obj = JSONObject()
            .put("cmd", "start_group_dc_net_round")
            .put("group_id_hex", groupIdHex)
            .put("round_id", roundId)
        if (!anonymousMessage.isNullOrBlank()) {
            obj.put("anonymous_message", anonymousMessage)
        }
        return dispatchRaw(obj)
    }

    fun getGroupDcNetRoundStatus(groupIdHex: String, roundId: Long): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "get_group_dc_net_round_status")
                .put("group_id_hex", groupIdHex)
                .put("round_id", roundId)
        )

    fun initiateContactMcElieceUpgrade(contactIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "initiate_contact_mc_eliece_upgrade")
                .put("contact_id_hex", contactIdHex)
        )

    fun syncGroupJoinLinksToAdmins(groupIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "sync_group_join_links_to_admins")
                .put("group_id_hex", groupIdHex)
        )

    fun exportOfflineAirGapBundle(): List<String> {
        val resp = dispatchRaw(JSONObject().put("cmd", "export_offline_air_gap_bundle"))
        val arr = resp.optJSONObject("data")?.optJSONArray("qr_uris") ?: return emptyList()
        return List(arr.length()) { arr.optString(it) }
    }

    fun relayAirGapBundleAsCarrier(offlineQrUris: List<String>): List<String> {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "relay_air_gap_bundle_as_carrier")
                .put("offline_qr_uris", JSONArray(offlineQrUris))
        )
        val arr = resp.optJSONObject("data")?.optJSONArray("carrier_qr_uris") ?: return emptyList()
        return List(arr.length()) { arr.optString(it) }
    }

    fun ingestCarrierAirGapBundle(carrierQrUris: List<String>): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "ingest_carrier_air_gap_bundle")
                .put("carrier_qr_uris", JSONArray(carrierQrUris))
        )

    fun setAirGapRole(role: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "set_air_gap_role").put("role", role))

    fun setTimezoneFlattening(enabled: Boolean): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "set_timezone_flattening").put("enabled", enabled))

    fun auditTextOpsec(text: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "audit_text_opsec").put("text", text))

    fun auditTextOpsecWarnings(text: String): List<String> {
        val resp = auditTextOpsec(text)
        val arr = resp.optJSONObject("data")?.optJSONArray("warnings") ?: return emptyList()
        val out = mutableListOf<String>()
        for (i in 0 until arr.length()) {
            val item = arr.opt(i)
            when (item) {
                is String -> when (item) {
                    "PossibleGpsCoordinates" -> out.add(trEnNow("Ham GPS koordinatı tespit edildi (konum sızıntısı riski)", "Raw GPS coordinates detected (location leak risk)"))
                    "PossibleIpv4Literal" -> out.add(trEnNow("IPv4 adresi tespit edildi", "IPv4 address detected"))
                    "PossibleEmailIdentifier" -> out.add(trEnNow("E-posta adresi tespit edildi (kimlik sızıntısı riski)", "Email address detected (identity leak risk)"))
                    "PossiblePhoneNumber" -> out.add(trEnNow("Telefon numarası tespit edildi (kimlik sızıntısı riski)", "Phone number detected (identity leak risk)"))
                    else -> out.add(item)
                }
                is JSONObject -> {
                    val canary = item.optJSONObject("CanaryWatermarksNeutralized")
                    if (canary != null) {
                        out.add(trEnNow("${canary.optInt("count")} görünmez filigran karakteri temizlendi", "${canary.optInt("count")} invisible watermark characters stripped"))
                    }
                }
            }
        }
        return out
    }

    fun toggleMessagePinStar(
        convIdHex: String,
        msgIdHex: String,
        pinned: Boolean? = null,
        starred: Boolean? = null,
    ): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "toggle_message_pin_star")
                .put("conversation_id_hex", convIdHex)
                .put("message_id_hex", msgIdHex)
                .apply {
                    if (pinned != null) put("pinned", pinned)
                    if (starred != null) put("starred", starred)
                }
        )

    fun downloadAttachmentBytes(manifestJson: String): ByteArray? {
        val manifestObj = runCatching { JSONObject(manifestJson) }.getOrNull() ?: return null
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "download_attachment")
                .put("manifest", manifestObj)
        )
        if (resp.optString("status") != "ok") return null
        val b64 = resp.optJSONObject("data")?.optString("bytes_b64") ?: return null
        return runCatching { Base64.decode(b64, Base64.DEFAULT) }.getOrNull()
    }

    fun getSelfProfile(): UiSelfProfile {
        val resp = dispatchRaw(JSONObject().put("cmd", "get_self_profile"))
        val d = resp.optJSONObject("data") ?: return UiSelfProfile()
        return parseSelfProfile(d)
    }

    fun updateSelfProfile(
        displayName: String? = null,
        bio: String? = null,
        handle: String? = null,
        avatarBytes: ByteArray? = null,
        avatarFilename: String? = null,
        avatarColorSeed: Int? = null,
        themeMode: String? = null,
        accentPalette: String? = null,
        fontScale: Float? = null,
        expertModeEnabled: Boolean? = null,
        camouflageMode: String? = null,
        defaultDisappearingSecs: Long? = null,
        clearDisappearing: Boolean = false,
        voiceAnonymizerDefault: Boolean? = null,
        hideNotificationPreviews: Boolean? = null,
        callVibrationEnabled: Boolean? = null,
        autoLockTimeoutSecs: Long? = null,
        languageCode: String? = null,
        voiceCodecMode: String? = null,
        useSecureKeyboardDefault: Boolean? = null,
        allowPlaintextMediaExport: Boolean? = null,
    ): UiSelfProfile? {
        val cmd = JSONObject().put("cmd", "update_self_profile").apply {
            if (displayName != null) put("display_name", displayName)
            if (bio != null) put("bio", bio)
            if (handle != null) put("handle", handle)
            if (avatarBytes != null) {
                put("avatar_bytes_b64", Base64.encodeToString(avatarBytes, Base64.NO_WRAP))
                put("avatar_filename", avatarFilename ?: "avatar.png")
            }
            if (avatarColorSeed != null) put("avatar_color_seed", avatarColorSeed)
            if (themeMode != null) put("theme_mode", themeMode)
            if (accentPalette != null) put("accent_palette", accentPalette)
            if (fontScale != null) put("font_scale", fontScale.toDouble())
            if (expertModeEnabled != null) put("expert_mode_enabled", expertModeEnabled)
            if (camouflageMode != null) put("camouflage_launcher_mode", camouflageMode)
            if (clearDisappearing) {
                put("default_disappearing_secs", JSONObject.NULL)
            } else if (defaultDisappearingSecs != null) {
                put("default_disappearing_secs", defaultDisappearingSecs)
            }
            if (voiceAnonymizerDefault != null) put("voice_anonymizer_default", voiceAnonymizerDefault)
            if (hideNotificationPreviews != null) put("hide_notification_previews", hideNotificationPreviews)
            if (callVibrationEnabled != null) put("call_vibration_enabled", callVibrationEnabled)
            if (autoLockTimeoutSecs != null) put("auto_lock_timeout_secs", autoLockTimeoutSecs)
            if (languageCode != null) put("language_code", languageCode)
            if (voiceCodecMode != null) put("voice_codec_mode", voiceCodecMode)
            if (useSecureKeyboardDefault != null) put("use_secure_keyboard_default", useSecureKeyboardDefault)
            if (allowPlaintextMediaExport != null) put("allow_plaintext_media_export", allowPlaintextMediaExport)
        }
        val resp = dispatchRaw(cmd)
        if (resp.optString("status") != "ok") return null
        val d = resp.optJSONObject("data") ?: return null
        return parseSelfProfile(d)
    }

    fun setLanguageCode(languageCode: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_language_code")
                .put("language_code", languageCode)
        )

    fun markConversationRead(convIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "mark_conversation_read")
                .put("conversation_id_hex", convIdHex)
        )

    fun setConversationDraft(convIdHex: String, draft: String?): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "set_conversation_draft")
                .put("conversation_id_hex", convIdHex)
                .put("draft", draft?.takeIf { it.isNotBlank() } ?: JSONObject.NULL)
        )

    fun downloadVoiceNotePcm(manifestJson: String): ShortArray? {
        val manifestObj = runCatching { JSONObject(manifestJson) }.getOrNull() ?: return null
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "download_voice_note_pcm")
                .put("manifest", manifestObj)
        )
        if (resp.optString("status") != "ok") return null
        val arr = resp.optJSONObject("data")?.optJSONArray("pcm_samples") ?: return null
        return ShortArray(arr.length()) { arr.optInt(it, 0).toShort() }
    }

    fun getPollTally(convIdHex: String, pollIdHex: String): UiPollTally? {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "get_poll_tally")
                .put("conversation_id_hex", convIdHex)
                .put("poll_id_hex", pollIdHex)
        )
        if (resp.optString("status") != "ok") return null
        val d = resp.optJSONObject("data") ?: return null
        val countsArr = d.optJSONArray("option_counts")
        val selfArr = d.optJSONArray("self_selected")
        return UiPollTally(
            pollIdHex = pollIdHex,
            optionCounts = if (countsArr != null) List(countsArr.length()) { countsArr.optInt(it, 0) } else emptyList(),
            totalVotes = d.optInt("total_votes", 0),
            selfSelected = if (selfArr != null) List(selfArr.length()) { selfArr.optInt(it, 0) } else emptyList(),
        )
    }

    fun pendingSmpQuestion(contactIdHex: String): String? {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "pending_smp_question")
                .put("contact_id_hex", contactIdHex)
        )
        if (resp.optString("status") != "ok") return null
        return resp.optJSONObject("data")?.optString("question")
            ?.takeIf { it.isNotBlank() && it != "null" }
    }

    fun updateGroupInfo(groupIdHex: String, title: String?, description: String?): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "update_group_info")
                .put("group_id_hex", groupIdHex)
                .apply {
                    if (title != null) put("title", title)
                    if (description != null) put("description", description)
                }
        )

    fun revokeGroupJoinLink(groupIdHex: String, tokenIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "revoke_group_join_link")
                .put("group_id_hex", groupIdHex)
                .put("token_id_hex", tokenIdHex)
        )

    fun getStorageStats(): UiStorageStats {
        val resp = dispatchRaw(JSONObject().put("cmd", "get_storage_stats"))
        val d = resp.optJSONObject("data") ?: return UiStorageStats()
        return UiStorageStats(
            conversationCount = d.optInt("conversation_count", 0),
            contactCount = d.optInt("contact_count", 0),
            messageCount = d.optInt("message_count", 0),
            mediaItemCount = d.optInt("media_item_count", 0),
            activeStoryCount = d.optInt("active_story_count", 0),
            totalMediaBytes = d.optLong("total_media_bytes", 0L),
        )
    }

    fun getSelfAvatarBytes(): ByteArray? {
        val resp = dispatchRaw(JSONObject().put("cmd", "get_self_avatar_bytes"))
        if (resp.optString("status") != "ok") return null
        val b64 = resp.optJSONObject("data")?.optString("avatar_b64")
            ?.takeIf { it.isNotBlank() && it != "null" } ?: return null
        return runCatching { Base64.decode(b64, Base64.DEFAULT) }.getOrNull()
    }

    fun updateContactDetails(
        contactIdHex: String,
        nickname: String? = null,
        notes: String? = null,
        favorite: Boolean? = null,
    ): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "update_contact_details")
                .put("contact_id_hex", contactIdHex)
                .apply {
                    if (nickname != null) put("local_nickname", nickname)
                    if (notes != null) put("local_notes", notes)
                    if (favorite != null) put("favorite", favorite)
                }
        )

    fun postStory(
        text: String,
        bgPalette: Int,
        mediaBytes: ByteArray? = null,
        mediaFilename: String? = null,
    ): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "post_story")
                .put("text", text)
                .put("bg_palette", bgPalette)
                .apply {
                    if (mediaBytes != null) {
                        put("media_bytes_b64", Base64.encodeToString(mediaBytes, Base64.NO_WRAP))
                        put("media_filename", mediaFilename ?: "story.png")
                    }
                }
        )

    fun listActiveStories(): List<UiStoryItem> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_active_stories"))
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    UiStoryItem(
                        storyIdHex = byteArrayJsonToHex(obj.opt("story_id")),
                        authorContactIdHex = obj.opt("author_contact_id")?.takeIf { it != JSONObject.NULL }
                            ?.let { byteArrayJsonToHex(it) },
                        authorName = obj.optString("author_name", trEnNow("Kullanıcı", "User")),
                        isSelf = obj.optBoolean("is_self", false),
                        text = obj.optString("text", ""),
                        bgPalette = obj.optInt("bg_palette", 0),
                        hasMedia = !obj.isNull("media_manifest"),
                        mediaManifestJson = obj.optJSONObject("media_manifest")?.toString(),
                        createdAtUnix = obj.optLong("created_at_unix", 0L),
                        expiresAtUnix = obj.optLong("expires_at_unix", 0L),
                        viewed = obj.optBoolean("viewed", false),
                    )
                )
            }
        }
    }

    fun markStoryViewed(storyIdHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "mark_story_viewed").put("story_id_hex", storyIdHex))

    fun deleteStory(storyIdHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "delete_story").put("story_id_hex", storyIdHex))

    fun sendPoll(
        convIdHex: String,
        question: String,
        options: List<String>,
        multiSelect: Boolean = false,
    ): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "send_poll")
                .put("conversation_id_hex", convIdHex)
                .put("question", question)
                .put("options", JSONArray(options))
                .put("multi_select", multiSelect)
        )

    fun votePoll(convIdHex: String, pollIdHex: String, selectedOptions: List<Int>): UiPollTally? {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "vote_poll")
                .put("conversation_id_hex", convIdHex)
                .put("poll_id_hex", pollIdHex)
                .put("selected_options", JSONArray(selectedOptions))
        )
        if (resp.optString("status") != "ok") return null
        val d = resp.optJSONObject("data") ?: return null
        val countsArr = d.optJSONArray("option_counts")
        val selfArr = d.optJSONArray("self_selected")
        return UiPollTally(
            pollIdHex = pollIdHex,
            optionCounts = if (countsArr != null) List(countsArr.length()) { countsArr.optInt(it, 0) } else emptyList(),
            totalVotes = d.optInt("total_votes", 0),
            selfSelected = if (selfArr != null) List(selfArr.length()) { selfArr.optInt(it, 0) } else emptyList(),
        )
    }

    fun sendSharedContact(convIdHex: String, displayName: String, inviteUri: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "send_shared_contact")
                .put("conversation_id_hex", convIdHex)
                .put("display_name", displayName)
                .put("invite_uri", inviteUri)
        )

    fun listStarredMessages(): List<UiStarredMessage> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_starred_messages"))
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val msgObj = obj.optJSONObject("message") ?: continue
                add(
                    UiStarredMessage(
                        conversationIdHex = byteArrayJsonToHex(obj.opt("conversation_id")),
                        conversationTitle = obj.optString("conversation_title", trEnNow("Sohbet", "Chat")),
                        message = parseUiMessage(msgObj),
                    )
                )
            }
        }
    }

    fun listConversationMedia(convIdHex: String): List<UiConversationMedia> {
        val resp = dispatchRaw(
            JSONObject()
                .put("cmd", "list_conversation_media")
                .put("conversation_id_hex", convIdHex)
        )
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val manifest = obj.optJSONObject("manifest") ?: continue
                add(
                    UiConversationMedia(
                        messageIdHex = byteArrayJsonToHex(obj.opt("message_id")),
                        createdAtUnix = obj.optLong("created_at_unix", 0L),
                        senderName = obj.optString("sender_name", ""),
                        kind = obj.optString("kind", "file"),
                        filename = manifest.optString("safe_filename", trEnNow("dosya", "file")),
                        sizeBytes = manifest.optLong("total_bytes", 0L),
                        manifestJson = manifest.toString(),
                    )
                )
            }
        }
    }

    fun listCallLogs(): List<UiCallLog> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_call_logs"))
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    UiCallLog(
                        callIdHex = byteArrayJsonToHex(obj.opt("call_id")),
                        contactIdHex = byteArrayJsonToHex(obj.opt("contact_id")),
                        outgoing = obj.optBoolean("outgoing", true),
                        isPtt = obj.optString("mode", "").contains("PushToTalk"),
                        status = obj.optString("status", "Ended"),
                        voiceAnonymized = obj.optBoolean("voice_anonymized", false),
                        startedAtUnix = obj.optLong("started_at_unix", 0L),
                        durationSecs = obj.optLong("duration_secs", 0L),
                    )
                )
            }
        }
    }

    fun clearCallLogs(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "clear_call_logs"))

    fun clearConversationHistory(convIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "clear_conversation_history")
                .put("conversation_id_hex", convIdHex)
        )

    fun saveChatFolders(folders: List<UiChatFolder>): JSONObject {
        val arr = JSONArray()
        for (f in folders) {
            arr.put(
                JSONObject()
                    .put("folder_id", f.folderId)
                    .put("title", f.title)
                    .put("include_dms", f.includeDms)
                    .put("include_groups", f.includeGroups)
                    .put("unread_only", f.unreadOnly)
                    .put("pinned_conv_ids", JSONArray())
            )
        }
        return dispatchRaw(JSONObject().put("cmd", "save_chat_folders").put("folders", arr))
    }

    fun listChatFolders(): List<UiChatFolder> {
        val resp = dispatchRaw(JSONObject().put("cmd", "list_chat_folders"))
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    UiChatFolder(
                        folderId = obj.optString("folder_id", "custom_$i"),
                        title = obj.optString("title", trEnNow("Klasör", "Folder")),
                        includeDms = obj.optBoolean("include_dms", true),
                        includeGroups = obj.optBoolean("include_groups", true),
                        unreadOnly = obj.optBoolean("unread_only", false),
                    )
                )
            }
        }
    }

    private fun parseSelfProfile(d: JSONObject): UiSelfProfile = UiSelfProfile(
        displayName = d.optString("display_name", if (StealthStorageConfig.isChameleonBuild) trEnNow("Kullanıcı", "User") else trEnNow("Piristu Kullanıcısı", "Piristu User")),
        bio = d.optString("bio", trEnNow("Müsait", "Available")),
        handle = d.optString("handle", ""),
        avatarColorSeed = d.optInt("avatar_color_seed", 0),
        themeMode = d.optString("theme_mode", "dark"),
        accentPalette = d.optString("accent_palette", "ocean"),
        fontScale = d.optDouble("font_scale", 1.0).toFloat(),
        expertModeEnabled = d.optBoolean("expert_mode_enabled", false),
        camouflageLauncherMode = d.optString("camouflage_launcher_mode", "SHADOW"),
        defaultDisappearingSecs = if (d.isNull("default_disappearing_secs")) null else d.optLong("default_disappearing_secs"),
        voiceAnonymizerDefault = d.optBoolean("voice_anonymizer_default", true),
        hideNotificationPreviews = d.optBoolean("hide_notification_previews", true),
        callVibrationEnabled = d.optBoolean("call_vibration_enabled", true),
        autoLockTimeoutSecs = d.optLong("auto_lock_timeout_secs", 60L),
        languageCode = d.optString("language_code", org.shadow.app.ui.defaultDeviceLang()).ifBlank { org.shadow.app.ui.defaultDeviceLang() },
        usbWipeWhenLocked = d.optBoolean("usb_wipe_when_locked", false),
        deadmanInactivityTtlSecs = if (d.isNull("deadman_inactivity_ttl_secs")) null else d.optLong("deadman_inactivity_ttl_secs"),
        voiceCodecMode = d.optString("voice_codec_mode", "codec2_700c").ifBlank { "codec2_700c" },
        useSecureKeyboardDefault = d.optBoolean("use_secure_keyboard_default", true),
        allowPlaintextMediaExport = d.optBoolean("allow_plaintext_media_export", false),
        globalZeroServerEnabled = d.optBoolean("global_zero_server_enabled", false),
        globalNetProfile = d.optString("global_net_profile", "balanced").ifBlank { "balanced" },
        globalPluggableTransport = d.optString("global_pluggable_transport", "direct").ifBlank { "direct" },
    )

    fun fetchNetworkHud(): UiNetworkHud {
        val resp = dispatchRaw(JSONObject().put("cmd", "network_hud"))
        val ok = resp.optString("status") == "ok"
        val data = resp.optJSONObject("data")
        val hopsJson = data?.optJSONArray("active_hops")
        val hops = if (hopsJson != null) List(hopsJson.length()) { hopsJson.optString(it) } else emptyList()
        return UiNetworkHud(
            backend = data?.optString("backend_name", if (ok) "Loopback" else "NATIVE OFFLINE").orEmpty(),
            dpiMode = data?.optString("dpi_obfuscation", if (ok) "AmneziaWG" else "UNAVAILABLE").orEmpty(),
            activeHops = hops,
            realPackets = data?.optLong("real_envelopes_emitted", 0L) ?: 0L,
            coverPackets = data?.optLong("cover_envelopes_emitted", 0L) ?: 0L,
            delegateActive = data?.optBoolean("delegate_connected", false) ?: false,
            blackoutDtnReady = data?.optBoolean("blackout_dtn_ready", false) ?: false,
            nativeConnected = ok,
            realMixnetHops = data?.optInt("real_mixnet_hops", 0) ?: 0,
            activePlanes = data?.optInt("active_planes", 1) ?: 1,
            pirOmrEnabled = data?.optBoolean("pir_omr_enabled", false) ?: false,
            quarantinedNodes = data?.optInt("quarantined_nodes", 0) ?: 0,
            estimatedRttMs = data?.optInt("estimated_rtt_ms", 0) ?: 0,
        )
    }

    fun fetchOmegaDefenseStatus(): UiOmegaDefenseStatus {
        val resp = dispatchRaw(JSONObject().put("cmd", "omega_defense_status"))
        val data = resp.optJSONObject("data")
        fun parseList(key: String): List<String> {
            val arr = data?.optJSONArray(key) ?: return emptyList()
            return List(arr.length()) { arr.optString(it) }
        }
        return UiOmegaDefenseStatus(
            isolationRole = data?.optString("isolation_role", "UNAVAILABLE").orEmpty(),
            tripleAeadCascade = data?.optString("triple_aead_cascade", "").orEmpty(),
            quadKemFamilies = parseList("quad_kem_families"),
            healthyPlanes = parseList("healthy_network_planes"),
            attackedPlanes = parseList("attacked_network_planes"),
            stegoCarriers = parseList("stego_carriers"),
            enfAudioScrubberActive = data?.optBoolean("enf_audio_scrubber_active", false) ?: false,
            canaryWatermarkShieldActive = data?.optBoolean("canary_watermark_shield_active", false) ?: false,
            rlweSingleServerPirReady = data?.optBoolean("rlwe_single_server_pir_ready", false) ?: false,
            dcnetUnconditionalRingReady = data?.optBoolean("dcnet_unconditional_ring_ready", false) ?: false,
            totalOtpRemainingBytes = data?.optLong("total_otp_remaining_bytes", 0L) ?: 0L,
            watermarksNeutralizedCount = data?.optLong("watermarks_neutralized_count", 0L) ?: 0L,
            timezoneFlatteningEnabled = data?.optBoolean("timezone_flattening_enabled", false) ?: false,
            timezoneFlattenerQueued = data?.optLong("timezone_flattener_queued", 0L) ?: 0L,
            isLiveNetwork = data?.optBoolean("is_live_network", false) ?: false,
            configuredEndpoints = parseList("configured_endpoints"),
            activeDpiMode = data?.optString("active_dpi_mode", "AmneziaWg").orEmpty(),
            fivePlaneAontEnabled = data?.optBoolean("five_plane_aont_enabled", false) ?: false,
            verifiedDirectoryEpoch = data?.optLong("verified_directory_epoch", 0L) ?: 0L,
            verifiedTufVersion = data?.optLong("verified_tuf_version", 0L) ?: 0L,
            dcnetRoundsCompleted = data?.optLong("dcnet_rounds_completed", 0L) ?: 0L,
            externalEntropyInjections = data?.optLong("external_entropy_injections", 0L) ?: 0L,
            mcelieceCodeKemReady = data?.optBoolean("mceliece_code_kem_ready", false) ?: false,
            realMixnetHops = data?.optInt("real_mixnet_hops", 0) ?: 0,
            activePlanesCount = data?.optInt("active_planes", data.optInt("active_planes_count", 1)) ?: 1,
        )
    }

    // === FAZ 2 / 4 / 5 / 6 BRIDGE COMMANDS (Global Zero-Server Net, Air-Gap Pairing, Kill-Pill) ===
    private val canarySeqCounter = java.util.concurrent.atomic.AtomicLong(1L)

    fun enableGlobalZeroServerNet(
        profile: String = "balanced",
        pluggableTransport: String = "direct",
        bridgeLines: List<String> = emptyList(),
        nymGatewayUri: String? = null,
        cacheDir: String? = null,
    ): JSONObject {
        val cmd = JSONObject()
            .put("cmd", "enable_global_zero_server_net")
            .put("profile", profile)
            .put("pluggable_transport", pluggableTransport)
            .put("bridge_lines", JSONArray(bridgeLines))
        if (!nymGatewayUri.isNullOrBlank()) cmd.put("nym_gateway_uri", nymGatewayUri)
        if (!cacheDir.isNullOrBlank()) cmd.put("cache_dir", cacheDir)
        return dispatchRaw(cmd)
    }

    fun importBridgeLine(line: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "import_bridge_line").put("raw_line", line.trim()))

    fun notifyNetworkRoaming(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "notify_network_roaming"))

    fun fetchGlobalPlaneStatus(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "global_plane_status"))

    fun fetchGlobalPlaneReports(): List<UiGlobalPlaneReport> {
        val resp = fetchGlobalPlaneStatus()
        if (resp.optString("status") != "ok") return emptyList()
        val arr = resp.optJSONArray("data") ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val stateRaw = o.opt("state")
                var label = "Disabled"
                var isReady = false
                var hops = 0
                var rtt = 0
                when (stateRaw) {
                    is String -> label = stateRaw
                    is JSONObject -> {
                        when {
                            stateRaw.has("Ready") -> {
                                val r = stateRaw.optJSONObject("Ready")
                                hops = r?.optInt("circuit_hops", 0) ?: 0
                                rtt = r?.optInt("rtt_ms", 0) ?: 0
                                isReady = true
                                label = "READY (${hops}h · ${rtt}ms)"
                            }
                            stateRaw.has("Bootstrapping") -> {
                                val b = stateRaw.optJSONObject("Bootstrapping")
                                label = "BOOT ${b?.optInt("percent", 0) ?: 0}%: ${b?.optString("summary", "").orEmpty()}"
                            }
                            stateRaw.has("StaggerWaiting") -> {
                                val w = stateRaw.optJSONObject("StaggerWaiting")
                                label = "STAGGER ${w?.optLong("remaining_secs", 0L) ?: 0L}s"
                            }
                            stateRaw.has("Degraded") -> {
                                val d = stateRaw.optJSONObject("Degraded")
                                label = "DEGRADED: ${d?.optString("reason", "").orEmpty()}"
                            }
                        }
                    }
                }
                add(
                    UiGlobalPlaneReport(
                        planeId = o.optString("plane_id", "plane_$i"),
                        displayName = o.optString("display_name", "Plane ${i + 1}"),
                        stateLabel = label,
                        isReady = isReady,
                        circuitHops = hops,
                        rttMs = rtt,
                        sharesSent = o.optLong("shares_sent", 0L),
                        sharesReceived = o.optLong("shares_received", 0L),
                        circuitPurges = o.optLong("circuit_purges", 0L),
                    )
                )
            }
        }
    }

    fun runLiveCanaryProbe(seq: Long = canarySeqCounter.getAndIncrement()): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "run_live_canary_probe").put("seq", seq))

    fun exportAirGapPairingKey(): String? {
        val resp = dispatchRaw(JSONObject().put("cmd", "export_air_gap_pairing_key"))
        return if (resp.optString("status") == "ok") {
            resp.optJSONObject("data")?.optString("key_hex")?.takeIf { it.length == 64 }
        } else null
    }

    fun importAirGapPairingKey(keyHex: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "import_air_gap_pairing_key").put("key_hex", keyHex.trim()))

    fun exportOfflineAirGapBundleKeepOutbox(): List<String> {
        val resp = dispatchRaw(JSONObject().put("cmd", "export_offline_air_gap_bundle_keep_outbox"))
        val arr = resp.optJSONObject("data")?.optJSONArray("qr_uris") ?: return emptyList()
        return List(arr.length()) { arr.optString(it) }
    }

    fun confirmAirGapOutboxCleared(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "confirm_air_gap_outbox_cleared"))

    fun getRemoteKillPillStatus(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "get_remote_kill_pill_status"))

    fun getRemoteKillPillTargetDigest(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "get_remote_kill_pill_target_digest"))

    fun sanitizeMediaBytesIsolated(rawBytes: ByteArray, filename: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "sanitize_media_bytes_isolated")
                .put("bytes_b64", android.util.Base64.encodeToString(rawBytes, android.util.Base64.NO_WRAP))
                .put("filename", filename)
        )

    fun configureRemoteKillPillGuardians(vksB64: List<String>, thresholdK: Int): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "configure_remote_kill_pill_guardians")
                .put("guardian_vks_b64", JSONArray(vksB64))
                .put("threshold_k", thresholdK)
        )

    fun signRemoteKillPillOrder(
        targetDigestHex: String,
        guardianIndex: Int = 0,
        existingPillB64: String? = null,
        ttlSecs: Long = 86_400L,
    ): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "sign_remote_kill_pill_order")
                .put("target_digest_hex", targetDigestHex.trim())
                .put("guardian_index", guardianIndex)
                .put("ttl_secs", ttlSecs)
                .apply {
                    if (!existingPillB64.isNullOrBlank()) {
                        put("existing_pill_b64", existingPillB64.trim())
                    }
                }
        )

    fun processRemoteKillPill(killPillB64: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "process_remote_kill_pill")
                .put("kill_pill_b64", killPillB64.trim())
        )

    fun queueTyping(convIdHex: String, isTyping: Boolean): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "queue_typing")
                .put("conversation_id_hex", convIdHex)
                .put("is_typing", isTyping)
        )

    fun retransmitUnacked(contactIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "retransmit_unacked")
                .put("contact_id_hex", contactIdHex)
        )

    fun purgeExpiredNow(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "purge_expired_now"))

    fun tickTimezoneFlattener(nowMs: Long = System.currentTimeMillis()): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "tick_timezone_flattener").put("now_ms", nowMs))

    fun provisionContactOtpPad(contactIdHex: String, padBytesB64: String, padIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "provision_contact_otp_pad")
                .put("contact_id_hex", contactIdHex)
                .put("pad_bytes_b64", padBytesB64.trim())
                .put("pad_id_hex", padIdHex.trim())
        )

    fun clearContactOtpPad(contactIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "clear_contact_otp_pad")
                .put("contact_id_hex", contactIdHex)
        )

    fun exportMultiDeviceSyncDelta(deviceIdHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "export_multi_device_sync_delta")
                .put("device_id_hex", deviceIdHex.trim())
        )

    fun applyMultiDeviceSyncDelta(deviceIdHex: String, syncKeyHex: String, deltaB64: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "apply_multi_device_sync_delta")
                .put("device_id_hex", deviceIdHex.trim())
                .put("sync_key_hex", syncKeyHex.trim())
                .put("delta_b64", deltaB64.trim())
        )

    fun getCamouflageTriggers(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "get_camouflage_triggers"))

    fun exportAirGapQrFountain(dropletCount: Int = 48): List<String> {
        val resp = dispatchRaw(
            JSONObject().put("cmd", "export_air_gap_qr_fountain").put("droplet_count", dropletCount)
        )
        val arr = resp.optJSONObject("data")?.optJSONArray("qr_uris") ?: return emptyList()
        return List(arr.length()) { arr.optString(it) }
    }

    fun verifyTufRelease(
        verifierB64: String,
        releaseB64: String,
        btProofB64: String,
        binaryB64: String,
        consistencyProofB64: String? = null,
    ): JSONObject {
        val cmd = JSONObject()
            .put("cmd", "verify_tuf_release")
            .put("verifier_b64", verifierB64.trim())
            .put("release_b64", releaseB64.trim())
            .put("bt_proof_b64", btProofB64.trim())
            .put("binary_b64", binaryB64.trim())
        if (!consistencyProofB64.isNullOrBlank()) {
            cmd.put("consistency_proof_b64", consistencyProofB64.trim())
        }
        return dispatchRaw(cmd)
    }

    fun exportDtnMeshBundle(payloadB64: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "dtn_export_bundle").put("payload_b64", payloadB64.trim()))

    fun ingestDtnMeshBundle(bundleB64: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "dtn_ingest_bundle").put("bundle_b64", bundleB64.trim()))

    fun loraEncodeKissFrames(payloadB64: String, meshChannelKeyHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "lora_encode_kiss")
                .put("payload_b64", payloadB64.trim())
                .put("mesh_channel_key_hex", meshChannelKeyHex.trim())
        )

    fun loraDecodeKissFrames(kissStreamB64: String, meshChannelKeyHex: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "lora_decode_kiss")
                .put("kiss_stream_b64", kissStreamB64.trim())
                .put("mesh_channel_key_hex", meshChannelKeyHex.trim())
        )

    fun enableGlobalZeroServerNetExtended(
        profile: String = "max_paranoia",
        pluggableTransport: String = "direct",
        bridgeLines: List<String> = emptyList(),
        nymGatewayUri: String? = null,
        veilidBootstraps: List<String> = emptyList(),
        i2pGarlicRelays: List<String> = emptyList(),
        socks5UdpProxy: String? = null,
        delayedReleaseMinMs: Long = 0L,
        delayedReleaseMaxMs: Long = 0L,
        cacheDir: String? = null,
    ): JSONObject {
        val cmd = JSONObject()
            .put("cmd", "enable_global_zero_server_net")
            .put("profile", profile)
            .put("pluggable_transport", pluggableTransport)
            .put("bridge_lines", JSONArray(bridgeLines))
            .put("veilid_bootstraps", JSONArray(veilidBootstraps))
            .put("i2p_garlic_relays", JSONArray(i2pGarlicRelays))
            .put("delayed_release_min_ms", delayedReleaseMinMs)
            .put("delayed_release_max_ms", delayedReleaseMaxMs)
        if (!nymGatewayUri.isNullOrBlank()) cmd.put("nym_gateway_uri", nymGatewayUri.trim())
        if (!socks5UdpProxy.isNullOrBlank()) cmd.put("socks5_udp_proxy", socks5UdpProxy.trim())
        if (!cacheDir.isNullOrBlank()) cmd.put("cache_dir", cacheDir)
        return dispatchRaw(cmd)
    }

    fun configureStealthStorage(containerFilename: String, slabMib: Long): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "configure_stealth_storage")
                .put("container_filename", containerFilename)
                .put("slab_mib", slabMib)
        )

    fun generateDicewarePassphrase(wordCount: Int = 6, separator: String = "-"): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "generate_diceware_passphrase")
                .put("word_count", wordCount)
                .put("separator", separator)
        )

    fun estimatePassphraseEntropy(passphrase: String): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "estimate_passphrase_entropy")
                .put("passphrase", passphrase)
        )

    fun ctap2BeginEnroll(rpId: String, fidoPin: String? = null): JSONObject {
        val cmd = JSONObject()
            .put("cmd", "ctap2_begin_enroll")
            .put("rp_id", rpId)
        if (!fidoPin.isNullOrEmpty()) cmd.put("fido_pin", fidoPin)
        return dispatchRaw(cmd)
    }

    fun ctap2BeginUnlock(
        rpId: String,
        credentialIdB64: String,
        saltB64: String,
        aaguidB64: String? = null,
        fidoPin: String? = null,
    ): JSONObject {
        val cmd = JSONObject()
            .put("cmd", "ctap2_begin_unlock")
            .put("rp_id", rpId)
            .put("credential_id_b64", credentialIdB64)
            .put("salt_b64", saltB64)
        if (!aaguidB64.isNullOrBlank()) cmd.put("aaguid_b64", aaguidB64)
        if (!fidoPin.isNullOrEmpty()) cmd.put("fido_pin", fidoPin)
        return dispatchRaw(cmd)
    }

    fun ctap2Step(responseBytes: ByteArray): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "ctap2_step")
                .put("response_b64", Base64.encodeToString(responseBytes, Base64.NO_WRAP))
        )

    fun ctap2Abort(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "ctap2_abort"))

    fun courierInit(integrityKeyHex: String? = null): JSONObject {
        val cmd = JSONObject().put("cmd", "courier_init")
        if (!integrityKeyHex.isNullOrBlank()) cmd.put("integrity_key_hex", integrityKeyHex.trim())
        return dispatchRaw(cmd)
    }

    fun courierEnableGlobalNet(
        profile: String = "max_paranoia",
        pluggableTransport: String = "direct",
        cacheDir: String? = null,
        localSimulationOnly: Boolean = false,
    ): JSONObject {
        val cmd = JSONObject()
            .put("cmd", "courier_enable_global_net")
            .put("profile", profile)
            .put("pluggable_transport", pluggableTransport)
            .put("local_simulation_only", localSimulationOnly)
        if (!cacheDir.isNullOrBlank()) cmd.put("cache_dir", cacheDir)
        return dispatchRaw(cmd)
    }

    fun courierConfigureLiveCluster(
        boxReplicas: List<LiveBoxEndpointConfig>,
        mixnodes: List<LiveMixNodeEndpointConfig> = emptyList(),
        delegateAddr: String? = null,
        delegatePubB64: String? = null,
        dpiMode: String = "amnezia",
    ): JSONObject {
        val replicas = JSONArray()
        for (b in boxReplicas) {
            replicas.put(
                JSONObject()
                    .put("addr", b.addr.trim())
                    .put("public_identity_b64", b.publicIdentityB64.trim())
                    .put("pow_bits", b.powBits.coerceIn(0, 20))
            )
        }
        val mixArr = JSONArray()
        for (m in mixnodes) {
            mixArr.put(
                JSONObject()
                    .put("node_id", m.nodeId.trim())
                    .put("addr", m.addr.trim())
                    .put("public_identity_b64", m.publicIdentityB64.trim())
                    .put("asn", m.asn)
                    .put("hosting_org", m.hostingOrg.trim())
                    .put("jurisdiction_iso2", m.jurisdictionIso2.trim().uppercase())
            )
        }
        val cmd = JSONObject()
            .put("cmd", "courier_configure_live_cluster")
            .put("box_replicas", replicas)
            .put("mixnodes", mixArr)
            .put("dpi_mode", dpiMode)
        if (!delegateAddr.isNullOrBlank() && !delegatePubB64.isNullOrBlank()) {
            cmd.put(
                "delegate",
                JSONObject()
                    .put("addr", delegateAddr.trim())
                    .put("public_identity_b64", delegatePubB64.trim())
            )
        }
        return dispatchRaw(cmd)
    }

    data class ParsedClusterManifest(
        val boxes: List<LiveBoxEndpointConfig>,
        val mixnodes: List<LiveMixNodeEndpointConfig>,
        val delegateAddr: String?,
        val delegatePubB64: String?,
        val dpiMode: String,
    )

    fun parseClusterManifestJson(rawJson: String): ParsedClusterManifest {
        val json = JSONObject(rawJson.trim())
        val defaultPow = json.optInt("pow_bits", 4).coerceIn(0, 20)
        val boxes = mutableListOf<LiveBoxEndpointConfig>()
        val boxArr = json.optJSONArray("boxes") ?: json.optJSONArray("box_replicas")
        if (boxArr != null) {
            for (i in 0 until boxArr.length()) {
                val o = boxArr.optJSONObject(i) ?: continue
                val addr = o.optString("addr").trim()
                val pub = o.optString("pub").ifBlank { o.optString("public_identity_b64") }.trim()
                val pow = o.optInt("pow_bits", defaultPow).coerceIn(0, 20)
                if (addr.isNotEmpty() && pub.isNotEmpty()) {
                    boxes.add(LiveBoxEndpointConfig(addr, pub, pow))
                }
            }
        }
        if (boxes.isEmpty()) {
            json.optString("box_lines").lines().map { it.trim() }.filter { it.isNotEmpty() }.forEach { line ->
                val parts = line.split("|")
                if (parts.size >= 2 && parts[0].isNotBlank() && parts[1].isNotBlank()) {
                    val pow = parts.getOrNull(2)?.trim()?.toIntOrNull()?.coerceIn(0, 20) ?: defaultPow
                    boxes.add(LiveBoxEndpointConfig(parts[0].trim(), parts[1].trim(), pow))
                }
            }
        }
        val mixnodes = mutableListOf<LiveMixNodeEndpointConfig>()
        val mixArr = json.optJSONArray("mixnodes")
        if (mixArr != null) {
            for (i in 0 until mixArr.length()) {
                val o = mixArr.optJSONObject(i) ?: continue
                val id = o.optString("id").ifBlank { o.optString("node_id") }.trim()
                val addr = o.optString("addr").trim()
                val pub = o.optString("pub").ifBlank { o.optString("public_identity_b64") }.trim()
                val asn = o.optInt("asn", 64512)
                val org = o.optString("org").ifBlank { o.optString("hosting_org", "Independent") }.trim()
                val iso = o.optString("iso").ifBlank { o.optString("jurisdiction_iso2", "CH") }.trim().uppercase()
                if (id.isNotEmpty() && addr.isNotEmpty() && pub.isNotEmpty()) {
                    mixnodes.add(LiveMixNodeEndpointConfig(id, addr, pub, asn, org, iso))
                }
            }
        }
        if (mixnodes.isEmpty()) {
            json.optString("mixnode_lines").lines().map { it.trim() }.filter { it.isNotEmpty() }.forEach { line ->
                val parts = line.split("|")
                if (parts.size >= 3 && parts[0].isNotBlank() && parts[1].isNotBlank() && parts[2].isNotBlank()) {
                    mixnodes.add(
                        LiveMixNodeEndpointConfig(
                            nodeId = parts[0].trim(),
                            addr = parts[1].trim(),
                            publicIdentityB64 = parts[2].trim(),
                            asn = parts.getOrNull(3)?.trim()?.toIntOrNull() ?: 64512,
                            hostingOrg = parts.getOrNull(4)?.trim()?.ifBlank { "Independent" } ?: "Independent",
                            jurisdictionIso2 = parts.getOrNull(5)?.trim()?.ifBlank { "CH" }?.uppercase() ?: "CH",
                        )
                    )
                }
            }
        }
        val delObj = json.optJSONObject("delegate")
        val delAddr = delObj?.optString("addr")?.trim()?.takeIf { it.isNotEmpty() }
        val delPub = delObj?.optString("pub")?.ifBlank { delObj.optString("public_identity_b64") }?.trim()?.takeIf { it.isNotEmpty() }
        val dpi = json.optString("dpi_mode", "amnezia").ifBlank { "amnezia" }
        return ParsedClusterManifest(boxes, mixnodes, delAddr, delPub, dpi)
    }

    fun courierIngestOfflineDroplet(qrUri: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "courier_ingest_offline_droplet").put("qr_uri", qrUri.trim()))

    fun courierExecuteBlindRelay(extraParityFrames: Int = 8): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "courier_execute_blind_relay").put("extra_parity_frames", extraParityFrames))

    fun courierRelayBatch(offlineQrUris: List<String>, extraParityFrames: Int = 8): JSONObject =
        dispatchRaw(
            JSONObject()
                .put("cmd", "courier_relay_batch")
                .put("offline_qr_uris", JSONArray(offlineQrUris))
                .put("extra_parity_frames", extraParityFrames)
        )

    fun courierResetScan(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "courier_reset_scan"))

    fun courierAuditZeroKeyCustody(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "courier_audit_zero_key_custody"))

    fun offlineIngestCarrierDroplet(qrUri: String): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "offline_ingest_carrier_droplet").put("qr_uri", qrUri.trim()))

    fun offlineResetCarrierScan(): JSONObject =
        dispatchRaw(JSONObject().put("cmd", "offline_reset_carrier_scan"))

    private fun byteArrayJsonToHex(raw: Any?): String {
        if (raw is String) return raw
        if (raw is JSONArray) {
            val sb = StringBuilder(raw.length() * 2)
            for (i in 0 until raw.length()) {
                sb.append(String.format("%02x", raw.optInt(i, 0) and 0xFF))
            }
            return sb.toString()
        }
        return ""
    }
}
