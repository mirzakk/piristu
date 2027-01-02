package org.shadow.app.ui

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.edit
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.AutoStories
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.ChatBubble
import androidx.compose.material.icons.rounded.People
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiCallLog
import org.shadow.app.bridge.UiChatFolder
import org.shadow.app.bridge.UiContact
import org.shadow.app.bridge.UiConversation
import org.shadow.app.bridge.UiConversationMedia
import org.shadow.app.bridge.UiGroupMetadata
import org.shadow.app.bridge.UiIncomingCall
import org.shadow.app.bridge.UiInviteBundle
import org.shadow.app.bridge.UiInvitePreview
import org.shadow.app.bridge.UiMessage
import org.shadow.app.bridge.UiNetworkHud
import org.shadow.app.bridge.UiOmegaDefenseStatus
import org.shadow.app.bridge.UiPollTally
import org.shadow.app.bridge.UiSearchHit
import org.shadow.app.bridge.UiSelfProfile
import org.shadow.app.bridge.UiStarredMessage
import org.shadow.app.bridge.UiStorageStats
import org.shadow.app.bridge.UiStoryItem
import androidx.compose.runtime.CompositionLocalProvider
import org.shadow.app.hardware.AudioCbrEngine
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.hardware.ShadowHcePairingService
import org.shadow.app.service.IsolatedCdrService
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.DeviceThreatReport
import org.shadow.app.security.HardwareKeystore
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.service.MixnetForegroundService
import org.shadow.app.ui.airgap.AirGapCourierScreen
import org.shadow.app.ui.calls.ActiveCallUiState
import org.shadow.app.ui.calls.CallsHistoryScreen
import org.shadow.app.ui.calls.IncomingCallOverlay
import org.shadow.app.ui.calls.MixnetVoiceCallScreen
import org.shadow.app.ui.camouflage.DecoyCalculatorScreen
import org.shadow.app.ui.camouflage.DecoyNotesScreen
import org.shadow.app.ui.chat.ChatInfoScreen
import org.shadow.app.ui.chat.ConversationScreen
import org.shadow.app.ui.components.SmoothTabTransition
import org.shadow.app.ui.contacts.ContactsScreen
import org.shadow.app.ui.groups.CreateOrJoinGroupDialog
import org.shadow.app.ui.home.ChatsTabScreen
import org.shadow.app.ui.home.ParanoiaHudBanner
import org.shadow.app.ui.omega.OmegaDefenseScreen
import org.shadow.app.ui.profile.ProfileAndSettingsScreen
import org.shadow.app.ui.settings.ParanoiaSettingsScreen
import org.shadow.app.ui.stories.StoriesScreen
import org.shadow.app.ui.theme.ShadowAccentPalette
import org.shadow.app.ui.theme.ShadowAppTheme
import org.shadow.app.ui.theme.ShadowThemeMode
import org.shadow.app.ui.vault.OnboardingWizardScreen
import org.shadow.app.ui.vault.VaultLockScreen
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom

private enum class ExpertOverlay {
    None,
    NetworkSettings,
    OmegaShield,
}

private data class RefreshedAppSnapshot(
    val selfProfile: UiSelfProfile,
    val selfAvatarBytes: ByteArray?,
    val storageStats: UiStorageStats,
    val conversations: List<UiConversation>,
    val contacts: List<UiContact>,
    val stories: List<UiStoryItem>,
    val callLogs: List<UiCallLog>,
    val customFolders: List<UiChatFolder>,
    val starredMessages: List<UiStarredMessage>,
    val incomingCall: UiIncomingCall?,
    val hud: UiNetworkHud,
    val omegaStatus: UiOmegaDefenseStatus,
    val activeMessages: List<UiMessage>,
    val activePollTallies: Map<String, UiPollTally>,
    val activeConvMedia: List<UiConversationMedia>,
    val activeGroupMeta: UiGroupMetadata?,
    val activePendingSmpQuestion: String?,
)

/**
 * Root Application Shell (`SHADOW` Consumer UX — Zero-ANR Off-Main-Thread CryptoIo,
 * Android 14/15 Compliant, Real Hardware Flows, Device Threat Shield & Full Lifecycle).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShadowAppRoot(
    pendingNfcUri: String? = null,
    pendingNfcHardwareVerified: Boolean = false,
    onConsumeNfcUri: () -> Unit = {},
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val vaultDir = remember { StealthStorageConfig.vaultDir(context).absolutePath }
    val containerFile = remember { StealthStorageConfig.vaultContainerFile(context) }

    var isVaultInitialized by remember { mutableStateOf(containerFile.exists()) }
    var unlocked by remember { mutableStateOf(VaultSessionManager.isUnlocked()) }
    var camouflagePassed by remember {
        mutableStateOf(
            VaultSessionManager.isUnlocked() ||
                (!StealthStorageConfig.isChameleonBuild &&
                    AppCamouflageManager.currentMode(context) == CamouflageMode.SHADOW)
        )
    }
    var showBlindCourierOverlay by remember { mutableStateOf(false) }
    var authBusy by remember { mutableStateOf(false) }
    var authError by remember { mutableStateOf<String?>(null) }

    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    var openConv by remember { mutableStateOf<UiConversation?>(null) }
    var jumpToMsgIdHex by remember { mutableStateOf<String?>(null) }
    var loadedMsgLimit by remember { mutableIntStateOf(50) }
    var showingChatInfo by remember { mutableStateOf(false) }
    var expertOverlay by remember { mutableStateOf(ExpertOverlay.None) }
    var profileSubPageKey by remember { mutableStateOf("Main") }
    var activeCall by remember { mutableStateOf<ActiveCallUiState?>(null) }
    var activeCallPttTx by remember { mutableStateOf(false) }
    var incomingCall by remember { mutableStateOf<UiIncomingCall?>(null) }

    var selfProfile by remember { mutableStateOf(UiSelfProfile()) }
    var selfAvatarBytes by remember { mutableStateOf<ByteArray?>(null) }
    var storageStats by remember { mutableStateOf(UiStorageStats()) }
    var conversations by remember { mutableStateOf<List<UiConversation>>(emptyList()) }
    var contacts by remember { mutableStateOf<List<UiContact>>(emptyList()) }
    var stories by remember { mutableStateOf<List<UiStoryItem>>(emptyList()) }
    var callLogs by remember { mutableStateOf<List<UiCallLog>>(emptyList()) }
    var customFolders by remember { mutableStateOf<List<UiChatFolder>>(emptyList()) }
    var starredMessages by remember { mutableStateOf<List<UiStarredMessage>>(emptyList()) }
    var searchHits by remember { mutableStateOf<List<UiSearchHit>>(emptyList()) }
    var networkHud by remember {
        mutableStateOf(UiNetworkHud("", "", emptyList(), 0, 0, false, false, false))
    }
    var omegaStatus by remember {
        mutableStateOf(
            UiOmegaDefenseStatus("", "", emptyList(), emptyList(), emptyList(), emptyList(), false, false, false, false, 0, 0, false, 0)
        )
    }
    var threatReport by remember { mutableStateOf<DeviceThreatReport?>(null) }

    var activeMessages by remember { mutableStateOf<List<UiMessage>>(emptyList()) }
    var activeGroupMeta by remember { mutableStateOf<UiGroupMetadata?>(null) }
    var activeConvMedia by remember { mutableStateOf<List<UiConversationMedia>>(emptyList()) }
    var activePendingSmpQuestion by remember { mutableStateOf<String?>(null) }
    val pollTallies = remember { mutableStateMapOf<String, UiPollTally>() }

    var lastContactInviteBundle by remember { mutableStateOf<UiInviteBundle?>(null) }
    var lastCreatedGroupJoinBundle by remember { mutableStateOf<UiInviteBundle?>(null) }
    var pendingCompactInviteCount by remember { mutableIntStateOf(0) }
    var showCreateGroupDialog by remember { mutableStateOf(false) }
    var openAddContactSheetTrigger by remember { mutableStateOf(false) }
    var openScannerDirectlyFromProfile by remember { mutableStateOf(false) }
    var pendingDeepLinkConfirmUri by remember { mutableStateOf<String?>(null) }
    var pendingDeepLinkPreview by remember { mutableStateOf<UiInvitePreview?>(null) }

    val notifPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    val callAudioPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}

    // Inspect DeviceSecurityShield threats off-main-thread on Lock Screen (no NetworkOnMainThreadException!)
    LaunchedEffect(Unit) {
        threatReport = DeviceSecurityShield.inspectDeviceThreatsAsync(context)
    }

    // PRT-15 FIX: Synchronize active voice call exemption with VaultSessionManager!
    LaunchedEffect(activeCall != null) {
        VaultSessionManager.setActiveVoiceCall(activeCall != null)
    }

    // VLN-28 FIX: Observe OS/lifecycle lock events & IMMEDIATELY WIPE ALL SENSITIVE COMPOSE RAM STATE!
    val lockEventCounter by VaultSessionManager.lockEvents.collectAsState()
    val contactPairedCounter by VaultSessionManager.contactPairedEvents.collectAsState()
    val inboundSyncCounter by VaultSessionManager.inboundSyncEvents.collectAsState()
    LaunchedEffect(lockEventCounter) {
        if (lockEventCounter > 0) {
            unlocked = false
            selectedTab = 0
            activeCall = null
            activeCallPttTx = false
            incomingCall = null
            openConv = null
            jumpToMsgIdHex = null
            showingChatInfo = false
            expertOverlay = ExpertOverlay.None
            profileSubPageKey = "Main"
            selfAvatarBytes?.fill(0)
            selfAvatarBytes = null
            conversations = emptyList()
            contacts = emptyList()
            stories = emptyList()
            callLogs = emptyList()
            customFolders = emptyList()
            starredMessages = emptyList()
            searchHits = emptyList()
            activeMessages = emptyList()
            activeGroupMeta = null
            activeConvMedia = emptyList()
            activePendingSmpQuestion = null
            pollTallies.clear()
            lastContactInviteBundle = null
            lastCreatedGroupJoinBundle = null
            pendingCompactInviteCount = 0
            ShadowHcePairingService.activePairingUri = null
            isVaultInitialized = containerFile.exists()
            camouflagePassed = (!StealthStorageConfig.isChameleonBuild &&
                AppCamouflageManager.currentMode(context) == CamouflageMode.SHADOW)
            showBlindCourierOverlay = false
            threatReport = DeviceSecurityShield.inspectDeviceThreatsAsync(context)
        }
    }

    // Predictive Back navigation handling across overlays, Chat Info, Conversation, and tabs
    BackHandler(enabled = showBlindCourierOverlay) {
        showBlindCourierOverlay = false
    }
    BackHandler(enabled = unlocked && (expertOverlay != ExpertOverlay.None || showingChatInfo || openConv != null || selectedTab != 0)) {
        when {
            expertOverlay != ExpertOverlay.None -> expertOverlay = ExpertOverlay.None
            showingChatInfo -> showingChatInfo = false
            openConv != null -> {
                openConv = null
                loadedMsgLimit = 50
            }
            selectedTab != 0 -> selectedTab = 0
        }
    }

    fun launchCryptoRefresh(afterMutation: (() -> Unit)? = null) {
        scope.launch {
            val curConvSnap = openConv
            val limitSnap = loadedMsgLimit
            val hasActiveCall = activeCall != null
            val snap = withContext(ShadowDispatchers.CryptoIo) {
                afterMutation?.invoke()
                val prof = ShadowCoreBridge.getSelfProfile()
                val avatar = ShadowCoreBridge.getSelfAvatarBytes()
                val stats = ShadowCoreBridge.getStorageStats()
                val convs = ShadowCoreBridge.listConversations()
                val cts = ShadowCoreBridge.listContacts()
                val sts = ShadowCoreBridge.listActiveStories()
                val logs = ShadowCoreBridge.listCallLogs()
                val flds = ShadowCoreBridge.listChatFolders()
                val stars = ShadowCoreBridge.listStarredMessages()
                val inc = if (hasActiveCall) null else ShadowCoreBridge.listIncomingCallsDetailed().firstOrNull()
                val hud = ShadowCoreBridge.fetchNetworkHud()
                val omega = ShadowCoreBridge.fetchOmegaDefenseStatus()

                var msgs: List<UiMessage> = emptyList()
                val tallies = mutableMapOf<String, UiPollTally>()
                var media: List<UiConversationMedia> = emptyList()
                var gMeta: UiGroupMetadata? = null
                var smpQ: String? = null
                curConvSnap?.let { c ->
                    msgs = ShadowCoreBridge.loadMessages(c.idHex, 0, limitSnap)
                    msgs.filter { it.kind == "poll" }.forEach { pm ->
                        ShadowCoreBridge.getPollTally(c.idHex, pm.idHex)?.let { tallies[pm.idHex] = it }
                    }
                    media = ShadowCoreBridge.listConversationMedia(c.idHex)
                    gMeta = c.groupIdHex?.let { ShadowCoreBridge.getGroupMetadata(it) }
                    smpQ = c.contactIdHex?.let { ShadowCoreBridge.pendingSmpQuestion(it) }
                }
                RefreshedAppSnapshot(
                    prof, avatar, stats, convs, cts, sts, logs, flds, stars, inc, hud, omega,
                    msgs, tallies, media, gMeta, smpQ
                )
            }
            if (selfProfile != snap.selfProfile) selfProfile = snap.selfProfile
            val avatarChanged = when {
                selfAvatarBytes == null && snap.selfAvatarBytes == null -> false
                selfAvatarBytes != null && snap.selfAvatarBytes != null -> !selfAvatarBytes!!.contentEquals(snap.selfAvatarBytes)
                else -> true
            }
            if (avatarChanged) selfAvatarBytes = snap.selfAvatarBytes
            if (storageStats != snap.storageStats) storageStats = snap.storageStats
            if (conversations != snap.conversations) conversations = snap.conversations
            if (contacts != snap.contacts) contacts = snap.contacts
            if (stories != snap.stories) stories = snap.stories
            if (callLogs != snap.callLogs) callLogs = snap.callLogs
            if (customFolders != snap.customFolders) customFolders = snap.customFolders
            if (starredMessages != snap.starredMessages) starredMessages = snap.starredMessages
            if (activeCall == null && incomingCall != snap.incomingCall) incomingCall = snap.incomingCall
            if (networkHud != snap.hud) networkHud = snap.hud
            if (omegaStatus != snap.omegaStatus) omegaStatus = snap.omegaStatus
            openConv?.let { cur ->
                snap.conversations.firstOrNull { it.idHex == cur.idHex }?.let { updated ->
                    if (updated != cur) openConv = updated
                }
                if (activeMessages != snap.activeMessages) activeMessages = snap.activeMessages
                if (pollTallies.toMap() != snap.activePollTallies) {
                    pollTallies.clear()
                    pollTallies.putAll(snap.activePollTallies)
                }
                if (activeConvMedia != snap.activeConvMedia) activeConvMedia = snap.activeConvMedia
                if (activeGroupMeta != snap.activeGroupMeta) activeGroupMeta = snap.activeGroupMeta
                if (activePendingSmpQuestion != snap.activePendingSmpQuestion) {
                    activePendingSmpQuestion = snap.activePendingSmpQuestion
                }
            }
        }
    }

    LaunchedEffect(contactPairedCounter, inboundSyncCounter) {
        if (contactPairedCounter > 0) {
            lastContactInviteBundle = null
            ShadowHcePairingService.activePairingUri = null
        }
        if (unlocked && (contactPairedCounter > 0 || inboundSyncCounter > 0)) {
            launchCryptoRefresh()
        }
    }

    fun showUserToast(msg: String) {
        android.os.Handler(android.os.Looper.getMainLooper()).post {
            android.widget.Toast.makeText(context, msg, android.widget.Toast.LENGTH_LONG).show()
        }
    }

    fun ensureActiveContactInvite(forceNew: Boolean) {
        val nowSecs = System.currentTimeMillis() / 1000L
        val existing = lastContactInviteBundle
        if (!forceNew && existing != null && (existing.expiresAtUnix == 0L || existing.expiresAtUnix > nowSecs + 120L)) {
            ShadowHcePairingService.activePairingUri = existing.uri
            return
        }
        if (forceNew) lastContactInviteBundle = null
        scope.launch {
            val bundle = withContext(ShadowDispatchers.CryptoIo) {
                ShadowCoreBridge.createContactInviteBundle(reuseExisting = !forceNew)
            }
            if (bundle != null) {
                lastContactInviteBundle = bundle
                ShadowHcePairingService.activePairingUri = bundle.uri
            } else {
                showUserToast(trEnNow("Davet oluşturulamadı — kasa kilidini kontrol edin.", "Failed to generate invite — check vault state."))
            }
        }
    }

    fun handleAcceptPairingUri(rawUri: String, nickname: String?, qrVerified: Boolean) {
        val extracted = SecureMediaAndNfcManager.extractPairingUri(rawUri) ?: rawUri.trim()
        val kind = SecureMediaAndNfcManager.classifyPairingUri(extracted)
        scope.launch {
            if (kind == SecureMediaAndNfcManager.PairingUriKind.AIRGAP_DROPLET) {
                val r = withContext(ShadowDispatchers.CryptoIo) {
                    ShadowCoreBridge.ingestAirGapQrDroplet(extracted)
                }
                if (r.optString("status") == "ok") {
                    val d = r.optJSONObject("data")
                    val complete = d?.optBoolean("complete", false) ?: false
                    val collected = d?.optInt("collected_rank", 0) ?: 0
                    val needed = d?.optInt("needed_k", 1) ?: 1
                    showUserToast(
                        if (complete) trEnNow("✓ Air-Gap QR paketi birleştirildi ve işlendi!", "✓ Air-Gap QR bundle reconstructed & processed!")
                        else trEnNow("Air-Gap QR karesi alındı ($collected/$needed) — kalan kareleri tarayın.", "Air-Gap QR droplet received ($collected/$needed) — scan remaining frames.")
                    )
                    if (complete) launchCryptoRefresh()
                } else {
                    showUserToast(trEnNow("Air-Gap QR hatası: ${r.optString("message")}", "Air-Gap QR error: ${r.optString("message")}"))
                }
                return@launch
            }
            val resp = withContext(ShadowDispatchers.CryptoIo) {
                when (kind) {
                    SecureMediaAndNfcManager.PairingUriKind.GROUP_COMPACT,
                    SecureMediaAndNfcManager.PairingUriKind.GROUP_FULL ->
                        ShadowCoreBridge.joinGroupViaLink(extracted)
                    else ->
                        ShadowCoreBridge.acceptContactInvite(extracted, nickname?.ifBlank { null }, qrVerified)
                }
            }
            if (resp.optString("status") == "ok") {
                val data = resp.optJSONObject("data")
                val state = data?.optString("state", "paired") ?: "paired"
                val isGroup = kind == SecureMediaAndNfcManager.PairingUriKind.GROUP_COMPACT ||
                    kind == SecureMediaAndNfcManager.PairingUriKind.GROUP_FULL
                if (isGroup) {
                    val gTitle = data?.optString("group_title", "").orEmpty().ifBlank { trEnNow("Grup", "Group") }
                    if (state == "pending_network") {
                        showUserToast(
                            trEnNow(
                                "⏳ '$gTitle' grup daveti doğrulandı — anonimlik ağı bağlanınca katılım otomatik gönderilecek.",
                                "⏳ '$gTitle' group invite verified — join request will complete automatically once Tor connects."
                            )
                        )
                    } else {
                        showUserToast(
                            trEnNow(
                                "✓ '$gTitle' grubuna katılım isteği gönderildi!",
                                "✓ Join request sent to '$gTitle'!"
                            )
                        )
                    }
                    launchCryptoRefresh()
                } else {
                    val peerName = data?.optString("display_name", "").orEmpty()
                        .ifBlank { nickname?.ifBlank { null } ?: trEnNow("Kişi", "Contact") }
                    val newConvId = data?.optString("conversation_id", "").orEmpty()
                    if (state == "pending_network") {
                        pendingCompactInviteCount += 1
                        showUserToast(
                            trEnNow(
                                "⏳ $peerName daveti doğrulandı — Tor ağı bağlanınca eşleşme otomatik tamamlanacak.",
                                "⏳ Invite verified for $peerName — pairing will finish automatically once Tor connects."
                            )
                        )
                        launchCryptoRefresh()
                    } else {
                        showUserToast(
                            if (qrVerified) trEnNow("✓ $peerName doğrulandı ve eklendi!", "✓ $peerName verified & added!")
                            else trEnNow("✓ $peerName eklendi!", "✓ $peerName added!")
                        )
                        val updatedConvs = withContext(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.listConversations()
                        }
                        launchCryptoRefresh()
                        if (newConvId.isNotBlank()) {
                            updatedConvs.firstOrNull { it.idHex == newConvId }?.let { dm ->
                                selectedTab = 0
                                openConv = dm
                                showingChatInfo = false
                            }
                        }
                    }
                }
            } else {
                val rawErr = resp.optString("message", "")
                val friendlyErr = when {
                    rawErr.contains("already a member", ignoreCase = true) ->
                        trEnNow("Bu grubun zaten üyesisiniz.", "You are already a member of this group.")
                    rawErr.contains("own invite", ignoreCase = true) ->
                        trEnNow("Kendi davet bağlantınızı kendinize ekleyemezsiniz.", "You cannot add your own invite link.")
                    rawErr.contains("expired", ignoreCase = true) ->
                        trEnNow("Bu davetin süresi dolmuş. Yeni bir davet isteyin.", "This invite has expired. Ask for a fresh invite.")
                    rawErr.contains("signature", ignoreCase = true) || rawErr.contains("tamper", ignoreCase = true) ->
                        trEnNow("Davet imzası doğrulanamadı (bozuk veya değiştirilmiş bağlantı).", "Invite signature verification failed (corrupted or tampered link).")
                    rawErr.contains("prefix", ignoreCase = true) || rawErr.contains("invalid", ignoreCase = true) ->
                        trEnNow("Geçersiz davet bağlantısı.", "Invalid invite link.")
                    else ->
                        trEnNow("Eşleşme başarısız: ${rawErr.ifBlank { "Bilinmeyen hata" }}", "Pairing failed: ${rawErr.ifBlank { "Unknown error" }}")
                }
                showUserToast(friendlyErr)
            }
        }
    }

    // VLN-57 + MIS-03 + ZERO-SERVER AUTO-BOOTSTRAP FIX: Start MixnetForegroundService ONLY once
    // unlocked, auto-start embedded 3-hop Tor Zero-Server Global Network when no custom cluster is
    // configured (so real phones can pair & message out-of-the-box with zero manual server setup!),
    // drain locked spooler, request POST_NOTIFICATIONS, inspect DeviceSecurityShield, and inject CSPRNG!
    LaunchedEffect(unlocked) {
        if (!unlocked) return@LaunchedEffect
        threatReport = DeviceSecurityShield.inspectDeviceThreatsAsync(context)
        MixnetForegroundService.startDataSync(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val spoolPath = File(vaultDir, "spool.enc").absolutePath
        // Store Arti Tor consensus/guard cache inside `vaultDir/public_net_cache` so:
        // 1. Re-unlocking after lock reuses the EXACT same warm Tor consensus cache (`service.rs:from_vault`)
        //    instead of triggering a cold 30-60s Tor bootstrap on every unlock!
        // 2. Emergency Panic Wipe (`vaultDir.deleteRecursively()`) cleanly shreds all Tor cache files too!
        val netCacheDir = File(vaultDir, "public_net_cache").absolutePath
        withContext(ShadowDispatchers.CryptoIo) {
            val rnd = ByteArray(64)
            SecureRandom().nextBytes(rnd)
            ShadowCoreBridge.injectHardwareEntropy(rnd)
            rnd.fill(0)
            ShadowCoreBridge.drainLockedSpooler(spoolPath)
            val camoResp = ShadowCoreBridge.getCamouflageTriggers()
            if (camoResp.optString("status") == "ok") {
                val cd = camoResp.optJSONObject("data")
                val cCode = cd?.optString("unlock_code").orEmpty()
                val nCode = cd?.optString("notes_trigger").orEmpty()
                if (cCode.isNotBlank() && nCode.isNotBlank()) {
                    AppCamouflageManager.saveCustomTriggers(context, cCode, nCode)
                }
            }
            val prof = ShadowCoreBridge.getSelfProfile()
            val omega = ShadowCoreBridge.fetchOmegaDefenseStatus()
            if (!prof.globalZeroServerEnabled && !omega.isLiveNetwork && omega.isolationRole != "OfflineAirGappedVault") {
                ShadowCoreBridge.enableGlobalZeroServerNet(
                    profile = "tor_only",
                    pluggableTransport = "direct",
                    cacheDir = netCacheDir,
                )
            }
        }
        launchCryptoRefresh()
    }

    // Phase 4 — Continuous 15-Second Unlocked Anti-Tamper Integrity Watchdog (Direct Syscalls + ELF .text):
    // When Strict Tamper Enforcement is enabled, any live Frida/ptrace/ELF tamper triggers instant Hard-Kill Lock!
    LaunchedEffect(unlocked) {
        if (!unlocked) return@LaunchedEffect
        while (unlocked) {
            delay(15_000L)
            val rep = DeviceSecurityShield.inspectDeviceThreatsAsync(context)
            threatReport = rep
            val criticalTamper = rep.tracerPidAttached ||
                rep.debuggerOrFridaDetected ||
                rep.rootOrTamperDetected ||
                rep.selinuxPermissive ||
                rep.elfTextTampered
            if (criticalTamper && DeviceSecurityShield.isStrictTamperEnforcementEnabled(context)) {
                VaultSessionManager.lockAndZeroizeImmediately(context, forceHardKill = true)
                break
            }
        }
    }

    // LIVE-BUG-25 FIX: Immediately fetch group metadata when opening a group or Group Info
    // instead of making the user wait behind a full 15-JNI snapshot refresh!
    LaunchedEffect(unlocked, openConv?.groupIdHex, showingChatInfo) {
        val gid = openConv?.groupIdHex
        if (!unlocked || gid == null) {
            if (activeGroupMeta != null) activeGroupMeta = null
            return@LaunchedEffect
        }
        val meta = withContext(ShadowDispatchers.CryptoIo) {
            ShadowCoreBridge.getGroupMetadata(gid)
        }
        if (openConv?.groupIdHex == gid && meta != null && activeGroupMeta != meta) {
            activeGroupMeta = meta
        }
    }

    // Background silent mixnet poller + inactivity auto-lock watchdog while unlocked (100% off main thread!)
    // LIVE-BUG-24 FIX: Only trigger a full 12-JNI Compose refresh when inbound events actually
    // arrive or an incoming call state changes — eliminates 2.5s idle UI recomposition thrashing!
    LaunchedEffect(unlocked, openConv?.idHex, loadedMsgLimit) {
        if (!unlocked) return@LaunchedEffect
        launchCryptoRefresh()
        var idleTicks = 0
        while (unlocked) {
            val budget = org.shadow.app.service.AdaptiveTrafficPolicy.evaluate(context, lockedSpooler = false)
            delay(budget.pollIntervalMs.coerceAtMost(6_000L))
            val timeout = selfProfile.autoLockTimeoutSecs
            if (timeout > 0L &&
                activeCall == null &&
                !VaultSessionManager.isSystemPickerActive() &&
                VaultSessionManager.idleDurationSecs() >= timeout
            ) {
                VaultSessionManager.lockAndZeroizeImmediately(context)
                break
            }
            val pollData = withContext(ShadowDispatchers.NetworkSyncIo) {
                ShadowCoreBridge.pollMixnetInbound()
            }
            if (pollData.optString("status") == "error" && pollData.optString("code") == "VAULT_AUTH_FAILED") {
                VaultSessionManager.lockAndZeroizeImmediately(context)
                break
            }
            val dataObj = pollData.optJSONObject("data")
            val newContacts = dataObj?.optInt("new_contacts", 0) ?: 0
            val admitted = dataObj?.optInt("admitted_group_members", 0) ?: 0
            val joinedGroups = dataObj?.optInt("joined_groups", 0) ?: 0
            val newEvents = dataObj?.optInt("new_events", 0) ?: 0
            val nextPendingCompact = dataObj?.optInt("pending_compact_invites", 0) ?: 0
            if (nextPendingCompact != pendingCompactInviteCount) {
                pendingCompactInviteCount = nextPendingCompact
            }
            if (newContacts > 0) {
                // Single-use invite was consumed or queued compact pairing completed!
                lastContactInviteBundle = null
                ShadowHcePairingService.activePairingUri = null
                showUserToast(
                    trEnNow(
                        "✓ Yeni kişi eşleşmesi tamamlandı!",
                        "✓ New contact paired!"
                    )
                )
            }
            if (joinedGroups > 0) {
                showUserToast(
                    trEnNow(
                        "✓ Gruba katılım tamamlandı!",
                        "✓ Joined group!"
                    )
                )
            }
            val hasInbound = (newContacts + admitted + joinedGroups + newEvents) > 0
            val needsCallCheck = activeCall == null && incomingCall != null
            idleTicks++
            if (hasInbound || needsCallCheck) {
                idleTicks = 0
                launchCryptoRefresh()
            } else if (idleTicks >= 6) {
                idleTicks = 0
                val pair = withContext(ShadowDispatchers.CryptoIo) {
                    ShadowCoreBridge.tickTimezoneFlattener(System.currentTimeMillis())
                    contacts.take(4).forEach { ct ->
                        ShadowCoreBridge.retransmitUnacked(ct.idHex)
                    }
                    val inc = if (activeCall != null) null else ShadowCoreBridge.listIncomingCallsDetailed().firstOrNull()
                    val hud = ShadowCoreBridge.fetchNetworkHud()
                    inc to hud
                }
                if (activeCall == null && pair.first != incomingCall) {
                    incomingCall = pair.first
                }
                val safeForHud = expertOverlay != ExpertOverlay.None ||
                    (selectedTab == 0 && openConv == null && !showCreateGroupDialog)
                if (safeForHud && pair.second != networkHud) {
                    networkHud = pair.second
                }
            }
        }
    }

    // NFC tap vs untrusted BROWSABLE deep-link handler:
    // - Physical NFC tap (`pendingNfcHardwareVerified == true`): accept with `qrVerified = true`.
    // - Untrusted deep link (`pendingNfcHardwareVerified == false`): ALWAYS require explicit user confirmation
    //   dialog and pass `qrVerified = false` so web links can NEVER spoof out-of-band verification!
    LaunchedEffect(pendingNfcUri, pendingNfcHardwareVerified, unlocked) {
        if (unlocked && !pendingNfcUri.isNullOrBlank()) {
            val uri = pendingNfcUri
            val isHwNfc = pendingNfcHardwareVerified
            onConsumeNfcUri()
            if (isHwNfc) {
                handleAcceptPairingUri(uri, null, qrVerified = true)
            } else {
                pendingDeepLinkPreview = null
                pendingDeepLinkConfirmUri = uri
            }
        }
    }

    // Separate effect keyed on `pendingDeepLinkConfirmUri` so calling `onConsumeNfcUri()` above
    // NEVER cancels the off-main-thread cryptographic signature preview (`inspectInviteUri`)!
    LaunchedEffect(pendingDeepLinkConfirmUri) {
        val uri = pendingDeepLinkConfirmUri
        if (uri.isNullOrBlank()) {
            pendingDeepLinkPreview = null
            return@LaunchedEffect
        }
        pendingDeepLinkPreview = withContext(ShadowDispatchers.CryptoIo) {
            ShadowCoreBridge.inspectInviteUri(uri)
        }
    }

    pendingDeepLinkConfirmUri?.let { untrustedUri ->
        val prev = pendingDeepLinkPreview
        val targetName = prev?.displayName?.ifBlank { null }
        val isGroupLink = prev?.kind == "group" || untrustedUri.contains("://g/") || untrustedUri.contains("://group-join/")
        androidx.compose.material3.AlertDialog(
            onDismissRequest = {
                pendingDeepLinkConfirmUri = null
                pendingDeepLinkPreview = null
            },
            title = {
                Text(
                    if (isGroupLink) trEnNow("Harici Grup Daveti", "External Group Invite")
                    else trEnNow("Harici Kişi Daveti", "External Contact Invite")
                )
            },
            text = {
                Text(
                    when {
                        prev?.isSelf == true -> trEnNow(
                            "Bu sizin kendi davet bağlantınız; kendinize ekleyemezsiniz.",
                            "This is your own invite link and cannot be added to yourself."
                        )
                        prev?.isExpired == true -> trEnNow(
                            "Bu davetin süresi dolmuş. Göndericiden yeni davet isteyin.",
                            "This invite link has expired. Ask the sender for a fresh invite."
                        )
                        targetName != null -> trEnNow(
                            "\"$targetName\" için doğrulanmamış bir harici davet açıldı. Gönderene güveniyorsanız kabul edin (yüz yüze QR/SMP yapana kadar Doğrulanmamış görünür).",
                            "An external invite for \"$targetName\" was opened. Accept only if you trust the sender (marked Unverified until QR/SMP check)."
                        )
                        else -> trEnNow(
                            "Doğrulanmamış bir bağlantı açıldı. Güveniyorsanız kabul edin:\n${untrustedUri.take(72)}…",
                            "An unverified external link was opened. Accept only if you trust the sender:\n${untrustedUri.take(72)}…"
                        )
                    }
                )
            },
            confirmButton = {
                androidx.compose.material3.TextButton(
                    enabled = prev?.isSelf != true && prev?.isExpired != true,
                    onClick = {
                        val u = untrustedUri
                        pendingDeepLinkConfirmUri = null
                        pendingDeepLinkPreview = null
                        handleAcceptPairingUri(u, null, qrVerified = false)
                    }
                ) {
                    Text(trEnNow("Kabul Et", "Accept"))
                }
            },
            dismissButton = {
                androidx.compose.material3.TextButton(onClick = {
                    pendingDeepLinkConfirmUri = null
                    pendingDeepLinkPreview = null
                }) {
                    Text(trEnNow("İptal", "Cancel"))
                }
            },
        )
    }

    fun startVoiceCallWithPermissions(contactIdHex: String, peerName: String, sas: String, pttMode: Boolean) {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            callAudioPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
            return
        }
        scope.launch {
            val resp = withContext(ShadowDispatchers.CryptoIo) {
                ShadowCoreBridge.startVoiceCall(contactIdHex, pttMode, selfProfile.voiceAnonymizerDefault)
            }
            val callId = resp.optJSONObject("data")?.optString("call_id").orEmpty()
            if (callId.isNotBlank()) {
                showingChatInfo = false
                activeCallPttTx = false
                activeCall = ActiveCallUiState(
                    callIdHex = callId,
                    peerName = peerName,
                    sasCode = sas,
                    pttMode = pttMode,
                    muted = false,
                    voiceAnonymized = selfProfile.voiceAnonymizerDefault,
                    speakerOn = false,
                    transportRttMs = networkHud.estimatedRttMs,
                )
                MixnetForegroundService.promoteForVoiceCall(context)
                AudioCbrEngine.requestVoiceFocus(context, isCall = true)
                AudioCbrEngine.setSpeakerphone(context, false)
                AudioCbrEngine.startLiveMixnetCbrLoop(
                    scope = scope,
                    callIdHex = callId,
                    onRemoteCallEnded = {
                        scope.launch(Dispatchers.Main) {
                            if (activeCall?.callIdHex == callId) {
                                AudioCbrEngine.stopLiveMixnetCbrLoop()
                                AudioCbrEngine.resetAudioRouting(context)
                                MixnetForegroundService.demoteAfterVoiceCall(context)
                                activeCall = null
                                activeCallPttTx = false
                                launchCryptoRefresh()
                            }
                        }
                    },
                ) {
                    val c = activeCall
                    c == null || c.muted || (c.pttMode && !activeCallPttTx)
                }
            }
        }
    }

    val themeMode = ShadowThemeMode.fromWire(selfProfile.themeMode)
    val accentPalette = ShadowAccentPalette.fromWire(selfProfile.accentPalette)

    SideEffect {
        CurrentShadowLang = selfProfile.languageCode
    }
    CompositionLocalProvider(LocalShadowLang provides selfProfile.languageCode) {
    ShadowAppTheme(
        mode = themeMode,
        accent = accentPalette,
        fontScale = selfProfile.fontScale,
    ) {
        Surface(
            modifier = Modifier
                .fillMaxSize()
                .safeDrawingPadding(),
            color = MaterialTheme.colorScheme.background,
        ) {
            // 1. Optional Camouflage Decoy Screen (Calculator / Notes with custom triggers)
            if (!camouflagePassed) {
                when (AppCamouflageManager.currentMode(context)) {
                    CamouflageMode.CALCULATOR -> DecoyCalculatorScreen(
                        onSecretUnlockTriggered = { camouflagePassed = true }
                    )
                    CamouflageMode.NOTES -> DecoyNotesScreen(
                        onSecretUnlockTriggered = { camouflagePassed = true }
                    )
                    else -> camouflagePassed = true
                }
                return@Surface
            }

            // 1b. Vaultless 2-Device Air-Gapped Optical Blind Courier Mode (reachable even with 0 vault!)
            if (showBlindCourierOverlay) {
                AirGapCourierScreen(
                    vaultUnlocked = unlocked,
                    initialOnlineCourierMode = !unlocked,
                    onBack = { showBlindCourierOverlay = false },
                    onOfflineVaultUpdated = { if (unlocked) launchCryptoRefresh() },
                )
                return@Surface
            }

            // 2. First-Time 3-Slot Plausible Deniability Onboarding Wizard (+ Diceware + FIDO2 + .shdw restore!)
            if (!isVaultInitialized) {
                OnboardingWizardScreen(
                    errorMessage = authError,
                    isBusy = authBusy,
                    onOpenBlindCourier = { showBlindCourierOverlay = true },
                    onSetupComplete = { profileDraft, realPin, duressPin, hiddenPin, panicPin, fido2Secret ->
                        if (authBusy) return@OnboardingWizardScreen
                        authBusy = true
                        authError = null
                        scope.launch {
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                runCatching {
                                    VaultSessionManager.awaitPendingLocksForUnlock()
                                    org.shadow.app.security.EncryptedShieldPrefs.putInt(context, "vault_slab_mib", profileDraft.slabMib.toInt())
                                    ShadowCoreBridge.configureStealthStorage(
                                        StealthStorageConfig.containerFileName,
                                        profileDraft.slabMib,
                                    )
                                    val deviceLang = defaultDeviceLang()
                                    ShadowCoreBridge.setLanguageCode(deviceLang)
                                    val hwPepper = HardwareKeystore.getOrCreateHardwarePepper(context)
                                    val initResp = ShadowCoreBridge.initializeVault3SlotsChars(
                                        vaultDir = vaultDir,
                                        realPin = realPin,
                                        duressPin = duressPin,
                                        hiddenPin = hiddenPin,
                                        panicPin = panicPin,
                                        hardwarePepper = hwPepper,
                                        fido2Secret = fido2Secret,
                                        fastKdfDev = false,
                                    )
                                    if (initResp.optString("status") == "ok") {
                                        if (!profileDraft.restoreRecoveryBundleB64.isNullOrBlank() &&
                                            profileDraft.restoreRecoveryShares.size >= 2
                                        ) {
                                            val recResp = ShadowCoreBridge.importFromRecoveryShares(
                                                profileDraft.restoreRecoveryBundleB64,
                                                profileDraft.restoreRecoveryShares,
                                            )
                                            if (recResp.optString("status") != "ok") {
                                                ShadowCoreBridge.lockAndZeroizeNative()
                                                return@runCatching recResp
                                            }
                                        } else if (profileDraft.restoreShdwUri != null &&
                                            !profileDraft.restoreShdwPassphrase.isNullOrBlank()
                                        ) {
                                            val impResp = ShadowCoreBridge.importBackupShdwStreaming(
                                                context,
                                                profileDraft.restoreShdwUri,
                                                profileDraft.restoreShdwPassphrase,
                                            )
                                            if (impResp.optString("status") != "ok") {
                                                ShadowCoreBridge.lockAndZeroizeNative()
                                                return@runCatching impResp
                                            }
                                        } else if (!profileDraft.restoreShdwB64.isNullOrBlank() &&
                                            !profileDraft.restoreShdwPassphrase.isNullOrBlank()
                                        ) {
                                            val impResp = ShadowCoreBridge.importBackupShdw(
                                                profileDraft.restoreShdwB64,
                                                profileDraft.restoreShdwPassphrase,
                                            )
                                            if (impResp.optString("status") != "ok") {
                                                ShadowCoreBridge.lockAndZeroizeNative()
                                                return@runCatching impResp
                                            }
                                        } else {
                                            ShadowCoreBridge.updateSelfProfile(
                                                displayName = profileDraft.displayName,
                                                bio = profileDraft.bio,
                                                avatarBytes = profileDraft.avatarBytes,
                                                avatarFilename = profileDraft.avatarFilename,
                                                avatarColorSeed = profileDraft.avatarColorSeed,
                                                languageCode = deviceLang,
                                            )
                                        }
                                    }
                                    initResp
                                }.getOrElse { ex ->
                                    realPin.fill('\u0000')
                                    duressPin?.fill('\u0000')
                                    hiddenPin?.fill('\u0000')
                                    panicPin?.fill('\u0000')
                                    fido2Secret?.fill(0)
                                    JSONObject()
                                        .put("status", "error")
                                        .put("code", "KEYSTORE_ERROR")
                                        .put("message", ex.message ?: "Keystore error")
                                }
                            }
                            authBusy = false
                            if (resp.optString("status") == "ok") {
                                VaultSessionManager.markUnlocked()
                                isVaultInitialized = true
                                unlocked = true
                                launchCryptoRefresh()
                            } else if (resp.optString("code") == "KEYSTORE_ERROR") {
                                authError = trEnNow(
                                    "Donanım anahtar deposu hatası: ${resp.optString("message")}",
                                    "Hardware keystore error: ${resp.optString("message")}"
                                )
                            } else {
                                authError = resp.optString("message", trEnNow("Kurulum tamamlanamadı.", "Setup could not be completed."))
                            }
                        }
                    },
                )
                return@Surface
            }

            // 3. Clean Modern Lock Screen (Zero-IME Passphrase + FIDO2 + StrongBox Biometric + Active Threat Shield!)
            if (!unlocked) {
                VaultLockScreen(
                    errorMessage = authError,
                    isBusy = authBusy,
                    threatReport = threatReport,
                    onOpenBlindCourier = { showBlindCourierOverlay = true },
                    onUnlockAttempt = { pinChars ->
                        if (authBusy) return@VaultLockScreen
                        authBusy = true
                        authError = null
                        scope.launch {
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                runCatching {
                                    VaultSessionManager.awaitPendingLocksForUnlock()
                                    val slabMib = org.shadow.app.security.EncryptedShieldPrefs.getInt(
                                        context,
                                        "vault_slab_mib",
                                        StealthStorageConfig.defaultSlabMib.toInt()
                                    ).toLong()
                                    ShadowCoreBridge.configureStealthStorage(StealthStorageConfig.containerFileName, slabMib)
                                    val hwPepper = HardwareKeystore.getOrCreateHardwarePepper(context)
                                    ShadowCoreBridge.unlockVaultChars(
                                        vaultDir = vaultDir,
                                        pin = pinChars,
                                        hardwarePepper = hwPepper,
                                        fastKdfDev = false,
                                    )
                                }.getOrElse { ex ->
                                    pinChars.fill('\u0000')
                                    JSONObject()
                                        .put("status", "error")
                                        .put("code", "KEYSTORE_ERROR")
                                        .put("message", ex.message ?: "Keystore error")
                                }
                            }
                            authBusy = false
                            when {
                                resp.optString("status") == "ok" -> {
                                    VaultSessionManager.markUnlocked()
                                    unlocked = true
                                    launchCryptoRefresh()
                                }
                                resp.optString("code") == "VAULT_PANIC_WIPED" -> {
                                    VaultSessionManager.triggerEmergencyPanicWipeAsync(context)
                                    isVaultInitialized = false
                                    unlocked = false
                                }
                                resp.optString("code") == "KEYSTORE_ERROR" -> {
                                    authError = trEnNow(
                                        "Donanım anahtar deposu hatası: ${resp.optString("message")}",
                                        "Hardware keystore error: ${resp.optString("message")}"
                                    )
                                }
                                else -> {
                                    authError = trEnNow("Parola veya PIN hatalı. Lütfen tekrar deneyin.", "Incorrect PIN or passphrase. Please try again.")
                                }
                            }
                        }
                    },
                    onUnlockWithFido2Attempt = { pinChars, fido2Secret ->
                        if (authBusy) {
                            pinChars.fill('\u0000')
                            fido2Secret.fill(0)
                            return@VaultLockScreen
                        }
                        authBusy = true
                        authError = null
                        scope.launch {
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                runCatching {
                                    VaultSessionManager.awaitPendingLocksForUnlock()
                                    val slabMib = org.shadow.app.security.EncryptedShieldPrefs.getInt(
                                        context,
                                        "vault_slab_mib",
                                        StealthStorageConfig.defaultSlabMib.toInt()
                                    ).toLong()
                                    ShadowCoreBridge.configureStealthStorage(StealthStorageConfig.containerFileName, slabMib)
                                    val hwPepper = HardwareKeystore.getOrCreateHardwarePepper(context)
                                    ShadowCoreBridge.unlockVaultWithFido2Chars(
                                        vaultDir = vaultDir,
                                        pin = pinChars,
                                        hardwarePepper = hwPepper,
                                        fido2Secret = fido2Secret,
                                        fastKdfDev = false,
                                    )
                                }.getOrElse { ex ->
                                    pinChars.fill('\u0000')
                                    fido2Secret.fill(0)
                                    JSONObject()
                                        .put("status", "error")
                                        .put("code", "KEYSTORE_ERROR")
                                        .put("message", ex.message ?: "Keystore error")
                                }
                            }
                            authBusy = false
                            when {
                                resp.optString("status") == "ok" -> {
                                    VaultSessionManager.markUnlocked()
                                    unlocked = true
                                    launchCryptoRefresh()
                                }
                                resp.optString("code") == "VAULT_PANIC_WIPED" -> {
                                    VaultSessionManager.triggerEmergencyPanicWipeAsync(context)
                                    isVaultInitialized = false
                                    unlocked = false
                                }
                                else -> {
                                    authError = trEnNow("Parola veya FIDO2 donanım faktörü hatalı.", "Incorrect passphrase or FIDO2 hardware factor.")
                                }
                            }
                        }
                    },
                    onUnlockWithAuthCipherAttempt = { pinChars, authCipher, fido2Secret ->
                        if (authBusy) {
                            pinChars.fill('\u0000')
                            fido2Secret?.fill(0)
                            return@VaultLockScreen
                        }
                        authBusy = true
                        authError = null
                        scope.launch {
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                runCatching {
                                    VaultSessionManager.awaitPendingLocksForUnlock()
                                    val slabMib = org.shadow.app.security.EncryptedShieldPrefs.getInt(
                                        context,
                                        "vault_slab_mib",
                                        StealthStorageConfig.defaultSlabMib.toInt()
                                    ).toLong()
                                    ShadowCoreBridge.configureStealthStorage(StealthStorageConfig.containerFileName, slabMib)
                                        val hwPepper = HardwareKeystore.openPepperWithAuthCipher(context, authCipher)
                                            ?: throw SecurityException("StrongBox biometric pepper decryption failed")
                                        ShadowCoreBridge.unlockVaultWithFido2Chars(
                                            vaultDir = vaultDir,
                                            pin = pinChars,
                                            hardwarePepper = hwPepper,
                                            fido2Secret = fido2Secret,
                                            fastKdfDev = false,
                                        )
                                }.getOrElse { ex ->
                                    pinChars.fill('\u0000')
                                    fido2Secret?.fill(0)
                                    JSONObject()
                                        .put("status", "error")
                                        .put("code", "KEYSTORE_ERROR")
                                        .put("message", ex.message ?: "StrongBox auth error")
                                }
                            }
                            authBusy = false
                            when {
                                resp.optString("status") == "ok" -> {
                                    VaultSessionManager.markUnlocked()
                                    unlocked = true
                                    launchCryptoRefresh()
                                }
                                resp.optString("code") == "VAULT_PANIC_WIPED" -> {
                                    VaultSessionManager.triggerEmergencyPanicWipeAsync(context)
                                    isVaultInitialized = false
                                    unlocked = false
                                }
                                else -> {
                                    authError = trEnNow("Parola veya StrongBox biyometrik doğrulama başarısız.", "Passphrase or StrongBox biometric unlock failed.")
                                }
                            }
                        }
                    },
                    onUnlockWithRecoveredPepperAttempt = { pinChars, recoveredPepper, fido2Secret ->
                        if (authBusy) {
                            pinChars.fill('\u0000')
                            recoveredPepper.fill(0)
                            fido2Secret?.fill(0)
                            return@VaultLockScreen
                        }
                        authBusy = true
                        authError = null
                        scope.launch {
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                runCatching {
                                    VaultSessionManager.awaitPendingLocksForUnlock()
                                    val slabMib = org.shadow.app.security.EncryptedShieldPrefs.getInt(
                                        context,
                                        "vault_slab_mib",
                                        StealthStorageConfig.defaultSlabMib.toInt()
                                    ).toLong()
                                    ShadowCoreBridge.configureStealthStorage(StealthStorageConfig.containerFileName, slabMib)
                                    ShadowCoreBridge.unlockVaultWithFido2Chars(
                                        vaultDir = vaultDir,
                                        pin = pinChars,
                                        hardwarePepper = recoveredPepper,
                                        fido2Secret = fido2Secret,
                                        fastKdfDev = false,
                                    )
                                }.getOrElse { ex ->
                                    pinChars.fill('\u0000')
                                    recoveredPepper.fill(0)
                                    fido2Secret?.fill(0)
                                    JSONObject()
                                        .put("status", "error")
                                        .put("code", "KEYSTORE_ERROR")
                                        .put("message", ex.message ?: "Recovery unlock error")
                                }
                            }
                            authBusy = false
                            when {
                                resp.optString("status") == "ok" -> {
                                    VaultSessionManager.markUnlocked()
                                    unlocked = true
                                    launchCryptoRefresh()
                                }
                                resp.optString("code") == "VAULT_PANIC_WIPED" -> {
                                    VaultSessionManager.triggerEmergencyPanicWipeAsync(context)
                                    isVaultInitialized = false
                                    unlocked = false
                                }
                                else -> {
                                    authError = trEnNow("Parola veya kurtarma faktörü hatalı.", "Passphrase or recovery factor failed.")
                                }
                            }
                        }
                    },
                )
                return@Surface
            }

            // 4a. Full-Screen Incoming Call Ringing Overlay (REAL caller lookup by contact_id!)
            val pendingIncoming = incomingCall
            if (activeCall == null && pendingIncoming != null) {
                val caller = contacts.firstOrNull { it.idHex == pendingIncoming.contactIdHex }
                val callerName = caller?.displayName ?: trEnNow("Gelen Arama", "Incoming Call")
                IncomingCallOverlay(
                    callerName = callerName,
                    callVibrationEnabled = selfProfile.callVibrationEnabled,
                    onAccept = {
                        if (ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                            callAudioPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                            return@IncomingCallOverlay
                        }
                        scope.launch {
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.acceptIncomingCall(
                                    pendingIncoming.callIdHex,
                                    selfProfile.voiceAnonymizerDefault
                                )
                            }
                            val sas = resp.optJSONObject("data")?.optString("sas") ?: "🛡️ 🔑 🧭 🦉"
                            incomingCall = null
                            activeCall = ActiveCallUiState(
                                callIdHex = pendingIncoming.callIdHex,
                                peerName = callerName,
                                sasCode = sas,
                                pttMode = false,
                                muted = false,
                                voiceAnonymized = selfProfile.voiceAnonymizerDefault,
                                speakerOn = false,
                                transportRttMs = networkHud.estimatedRttMs,
                            )
                            MixnetForegroundService.promoteForVoiceCall(context)
                            AudioCbrEngine.requestVoiceFocus(context, isCall = true)
                            AudioCbrEngine.setSpeakerphone(context, false)
                            activeCallPttTx = false
                            val acceptedCallId = pendingIncoming.callIdHex
                            AudioCbrEngine.startLiveMixnetCbrLoop(
                                scope = scope,
                                callIdHex = acceptedCallId,
                                onRemoteCallEnded = {
                                    scope.launch(Dispatchers.Main) {
                                        if (activeCall?.callIdHex == acceptedCallId) {
                                            AudioCbrEngine.stopLiveMixnetCbrLoop()
                                            AudioCbrEngine.resetAudioRouting(context)
                                            MixnetForegroundService.demoteAfterVoiceCall(context)
                                            activeCall = null
                                            activeCallPttTx = false
                                            launchCryptoRefresh()
                                        }
                                    }
                                },
                            ) {
                                val c = activeCall
                                c == null || c.muted || (c.pttMode && !activeCallPttTx)
                            }
                        }
                    },
                    onReject = {
                        val cid = pendingIncoming.callIdHex
                        incomingCall = null
                        launchCryptoRefresh { ShadowCoreBridge.rejectIncomingCall(cid) }
                    },
                )
                return@Surface
            }

            // 4b. Full-Screen Active Voice Call Overlay (REAL AudioManager speaker + PTT + Anonymizer!)
            val curCall = activeCall
            if (curCall != null) {
                MixnetVoiceCallScreen(
                    activeCall = curCall,
                    onToggleMute = { activeCall = curCall.copy(muted = !curCall.muted) },
                    onToggleSpeaker = {
                        val next = !curCall.speakerOn
                        activeCall = curCall.copy(speakerOn = next)
                        AudioCbrEngine.setSpeakerphone(context, next)
                    },
                    onTogglePttMode = {
                        val nextPtt = !curCall.pttMode
                        activeCallPttTx = false
                        activeCall = curCall.copy(pttMode = nextPtt)
                        scope.launch(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.setCallPttTransmitting(curCall.callIdHex, false)
                        }
                    },
                    onPttTransmittingChanged = { tx ->
                        activeCallPttTx = tx
                        scope.launch(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.setCallPttTransmitting(curCall.callIdHex, tx)
                        }
                    },
                    onToggleAnonymizer = {
                        val nextAnon = !curCall.voiceAnonymized
                        activeCall = curCall.copy(voiceAnonymized = nextAnon)
                        scope.launch(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.setCallAnonymizer(curCall.callIdHex, nextAnon)
                        }
                    },
                    onHangup = {
                        AudioCbrEngine.stopLiveMixnetCbrLoop()
                        AudioCbrEngine.resetAudioRouting(context)
                        MixnetForegroundService.demoteAfterVoiceCall(context)
                        val cid = curCall.callIdHex
                        activeCall = null
                        launchCryptoRefresh { ShadowCoreBridge.hangupVoiceCall(cid) }
                    },
                )
                return@Surface
            }

            // 5. Optional Expert Security Sub-Screens
            if (expertOverlay != ExpertOverlay.None) {
                Scaffold(
                    topBar = {
                        TopAppBar(
                            navigationIcon = {
                                IconButton(onClick = { expertOverlay = ExpertOverlay.None }) {
                                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = trEnNow("Geri", "Back"))
                                }
                            },
                            title = {
                                Text(
                                    text = if (expertOverlay == ExpertOverlay.NetworkSettings) {
                                        trEnNow("Gelişmiş Ağ & Kasa", "Advanced Network & Vault")
                                    } else {
                                        trEnNow("${StealthStorageConfig.brandName()} Kalkan", "${StealthStorageConfig.brandName()} Shield")
                                    },
                                    fontWeight = FontWeight.Bold,
                                )
                            },
                        )
                    }
                ) { pad ->
                    Box(modifier = Modifier.fillMaxSize().padding(pad)) {
                        if (expertOverlay == ExpertOverlay.NetworkSettings) {
                            ParanoiaSettingsScreen(
                                hud = networkHud,
                                onNetworkConfigChanged = { launchCryptoRefresh() },
                                onLockVaultNow = {
                                    expertOverlay = ExpertOverlay.None
                                    VaultSessionManager.lockAndZeroizeImmediately(context)
                                },
                                onPanicWipeNow = {
                                    expertOverlay = ExpertOverlay.None
                                    VaultSessionManager.triggerEmergencyPanicWipeAsync(context)
                                },
                            )
                        } else {
                            OmegaDefenseScreen(
                                status = omegaStatus,
                                isGlobalZeroServer = selfProfile.globalZeroServerEnabled,
                                initialGlobalNetProfile = selfProfile.globalNetProfile,
                                initialGlobalPtMode = selfProfile.globalPluggableTransport,
                                onSelectIsolationRole = { role ->
                                    launchCryptoRefresh { ShadowCoreBridge.setAirGapRole(role) }
                                },
                                onToggleTimezoneFlattening = { enabled ->
                                    launchCryptoRefresh { ShadowCoreBridge.setTimezoneFlattening(enabled) }
                                },
                                onToggleFivePlaneAont = { enabled ->
                                    launchCryptoRefresh { ShadowCoreBridge.setFivePlaneAontSplit(enabled) }
                                },
                                onRemoteKillPillExecuted = {
                                    expertOverlay = ExpertOverlay.None
                                    VaultSessionManager.triggerEmergencyPanicWipeAsync(context)
                                },
                                onOpenAirGapCourier = {
                                    expertOverlay = ExpertOverlay.None
                                    showBlindCourierOverlay = true
                                },
                                onRefreshStatus = { launchCryptoRefresh() },
                            )
                        }
                    }
                }
                return@Surface
            }

            // 6. Contact Info / Group Info Screen
            val currentConv = openConv
            if (currentConv != null && showingChatInfo) {
                val peerContact = currentConv.contactIdHex?.let { cid -> contacts.firstOrNull { it.idHex == cid } }
                val starredHere = activeMessages.filter { it.starred }
                ChatInfoScreen(
                    conversation = currentConv,
                    contact = peerContact,
                    groupMeta = activeGroupMeta,
                    sharedMedia = activeConvMedia,
                    starredInConv = starredHere,
                    pendingSmpQuestion = activePendingSmpQuestion,
                    onBack = { showingChatInfo = false },
                    onStartVoiceCall = {
                        val cid = currentConv.contactIdHex ?: return@ChatInfoScreen
                        startVoiceCallWithPermissions(
                            cid,
                            currentConv.title,
                            peerContact?.sasFingerprint ?: "🛡️ 🔑 🧭 🦉",
                            false
                        )
                    },
                    onToggleMute = {
                        launchCryptoRefresh {
                            ShadowCoreBridge.setConversationFlags(currentConv.idHex, muted = !currentConv.muted)
                        }
                    },
                    onToggleFavorite = { fav ->
                        peerContact?.let {
                            launchCryptoRefresh { ShadowCoreBridge.updateContactDetails(it.idHex, favorite = fav) }
                        }
                    },
                    onUpdateNicknameAndNotes = { nick, notes ->
                        peerContact?.let {
                            launchCryptoRefresh { ShadowCoreBridge.updateContactDetails(it.idHex, nickname = nick, notes = notes) }
                        }
                    },
                    onSetDisappearingSecs = { secs ->
                        launchCryptoRefresh {
                            ShadowCoreBridge.setConversationFlags(
                                currentConv.idHex,
                                ttlSecs = secs,
                                clearTtl = (secs == null)
                            )
                        }
                    },
                    onSetEphemeralRamOnly = { enabled ->
                        launchCryptoRefresh {
                            ShadowCoreBridge.setConversationEphemeralRamOnly(currentConv.idHex, enabled)
                        }
                    },
                    onProvisionOtpPad = { padB64, padIdHex ->
                        peerContact?.let { ct ->
                            launchCryptoRefresh {
                                ShadowCoreBridge.provisionContactOtpPad(ct.idHex, padB64, padIdHex)
                            }
                        }
                    },
                    onClearOtpPad = {
                        peerContact?.let { ct ->
                            launchCryptoRefresh {
                                ShadowCoreBridge.clearContactOtpPad(ct.idHex)
                            }
                        }
                    },
                    onStartFriendlyVerification = { q, a ->
                        peerContact?.let {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.startSmp(it.idHex, q, a)
                                }
                                showUserToast(
                                    if (r.optString("status") == "ok") trEnNow("✓ ZK-SMP güvenlik sorusu gönderildi!", "✓ ZK-SMP verification question sent!")
                                    else trEnNow("Doğrulama gönderilemedi: ${r.optString("message")}", "Verification failed: ${r.optString("message")}")
                                )
                                launchCryptoRefresh()
                            }
                        }
                    },
                    onRespondFriendlyVerification = { answer ->
                        peerContact?.let {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.respondSmp(it.idHex, answer)
                                }
                                showUserToast(
                                    if (r.optString("status") == "ok") trEnNow("✓ Güvenlik cevabı gönderildi!", "✓ Verification response sent!")
                                    else trEnNow("Doğrulama cevabı başarısız: ${r.optString("message")}", "Verification reply failed: ${r.optString("message")}")
                                )
                                launchCryptoRefresh()
                            }
                        }
                    },
                    onUpdateGroupInfo = { title, desc ->
                        currentConv.groupIdHex?.let {
                            launchCryptoRefresh { ShadowCoreBridge.updateGroupInfo(it, title, desc) }
                        }
                    },
                    onCreateGroupJoinBundle = { reuseExisting ->
                        val gid = currentConv.groupIdHex
                        if (gid == null) null
                        else withContext(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.createGroupJoinLinkBundle(gid, 86_400L, 25, reuseExisting = reuseExisting)
                        }
                    },
                    onRemoveGroupMember = { leafIdx ->
                        currentConv.groupIdHex?.let {
                            launchCryptoRefresh { ShadowCoreBridge.removeGroupMember(it, leafIdx) }
                        }
                    },
                    onBanGroupMember = { leafIdx ->
                        currentConv.groupIdHex?.let {
                            launchCryptoRefresh { ShadowCoreBridge.banGroupMember(it, leafIdx) }
                        }
                    },
                    onUnbanGroupMember = { vkHex ->
                        currentConv.groupIdHex?.let {
                            launchCryptoRefresh { ShadowCoreBridge.unbanGroupMember(it, vkHex) }
                        }
                    },
                    onRevokeGroupJoinLink = { tokenIdHex ->
                        currentConv.groupIdHex?.let {
                            launchCryptoRefresh { ShadowCoreBridge.revokeGroupJoinLink(it, tokenIdHex) }
                        }
                    },
                    onToggleGroupAdmin = { leafIdx, makeAdmin ->
                        currentConv.groupIdHex?.let {
                            launchCryptoRefresh {
                                ShadowCoreBridge.changeGroupMemberRole(it, leafIdx, if (makeAdmin) "admin" else "member")
                            }
                        }
                    },
                    onLeaveGroup = {
                        currentConv.groupIdHex?.let { gid ->
                            showingChatInfo = false
                            openConv = null
                            launchCryptoRefresh { ShadowCoreBridge.leaveGroup(gid) }
                        }
                    },
                    onDeleteContact = {
                        peerContact?.let { ct ->
                            showingChatInfo = false
                            openConv = null
                            launchCryptoRefresh { ShadowCoreBridge.deleteContact(ct.idHex) }
                        }
                    },
                    onDeleteConversation = {
                        showingChatInfo = false
                        openConv = null
                        launchCryptoRefresh { ShadowCoreBridge.deleteConversation(currentConv.idHex) }
                    },
                    onBlockContact = { blocked ->
                        peerContact?.let {
                            launchCryptoRefresh { ShadowCoreBridge.setContactBlocked(it.idHex, blocked) }
                        }
                    },
                    onClearHistory = {
                        launchCryptoRefresh { ShadowCoreBridge.clearConversationHistory(currentConv.idHex) }
                    },
                )
                return@Surface
            }

            // 7. Full Conversation Chat Screen
            if (currentConv != null) {
                val peerContact = currentConv.contactIdHex?.let { cid -> contacts.firstOrNull { it.idHex == cid } }
                val subtitle = when {
                    currentConv.isSavedMessages -> trEnNow("Kişisel şifreli notlarınız", "Your private encrypted notes")
                    currentConv.isGroup -> trEnNow("${activeGroupMeta?.members?.size ?: 1} üye", "${activeGroupMeta?.members?.size ?: 1} members")
                    currentConv.disappearingSecs != null -> trEnNow("Kaybolan mesajlar açık", "Disappearing messages on")
                    peerContact != null && peerContact.bio.isNotBlank() -> peerContact.bio
                    else -> trEnNow("Uçtan uca gizli sohbet", "End-to-end encrypted chat")
                }
                ConversationScreen(
                    conversation = currentConv,
                    messages = activeMessages,
                    allConversations = conversations,
                    contacts = contacts,
                    pollTallies = pollTallies,
                    subtitleText = subtitle,
                    defaultVoiceAnonymizer = selfProfile.voiceAnonymizerDefault,
                    useSecureKeyboardDefault = selfProfile.useSecureKeyboardDefault,
                    allowPlaintextExport = selfProfile.allowPlaintextMediaExport,
                    pendingSmpQuestion = activePendingSmpQuestion,
                    jumpToMessageIdHex = jumpToMsgIdHex,
                    onConsumeJumpToMessage = { jumpToMsgIdHex = null },
                    onRespondSmpInline = { answer ->
                        peerContact?.let {
                            launchCryptoRefresh { ShadowCoreBridge.respondSmp(it.idHex, answer) }
                        }
                    },
                    onBack = {
                        AudioCbrEngine.stopGroupPttPlayoutLoop()
                        openConv = null
                        jumpToMsgIdHex = null
                        showingChatInfo = false
                        loadedMsgLimit = 50
                    },
                    onOpenChatInfo = { showingChatInfo = true },
                    onStartVoiceCall = {
                        val cid = currentConv.contactIdHex ?: return@ConversationScreen
                        startVoiceCallWithPermissions(
                            cid,
                            currentConv.title,
                            peerContact?.sasFingerprint ?: "🛡️ 🔑 🧭 🦉",
                            false
                        )
                    },
                    onStartGroupPtt = {
                        currentConv.groupIdHex?.let { gid ->
                            scope.launch(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.startGroupPtt(gid, selfProfile.voiceAnonymizerDefault)
                            }
                        }
                    },
                    onSendGroupPttPcm = { pcm ->
                        currentConv.groupIdHex?.let { gid ->
                            scope.launch(ShadowDispatchers.CryptoIo) {
                                try {
                                    if (pcm == null || pcm.isEmpty()) {
                                        ShadowCoreBridge.sendGroupPttFrame(gid, null)
                                    } else {
                                        var off = 0
                                        while (off < pcm.size) {
                                            val end = (off + 6400).coerceAtMost(pcm.size)
                                            val chunk = pcm.copyOfRange(off, end)
                                            try {
                                                ShadowCoreBridge.sendGroupPttFrame(gid, chunk)
                                            } finally {
                                                chunk.fill(0)
                                            }
                                            off = end
                                        }
                                    }
                                } finally {
                                    pcm?.fill(0)
                                }
                            }
                        } ?: pcm?.fill(0)
                    },
                    onGenerateShareInviteUri = {
                        withContext(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.createContactInviteBundle(reuseExisting = false)?.uri
                        }
                    },
                    onDraftChanged = { draftText ->
                        scope.launch(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.setConversationDraft(currentConv.idHex, draftText)
                        }
                    },
                    onSendText = { text, replyTo ->
                        launchCryptoRefresh {
                            val r = ShadowCoreBridge.sendText(currentConv.idHex, text, replyTo)
                            if (r.optString("status") == "error") {
                                android.os.Handler(android.os.Looper.getMainLooper()).post {
                                    android.widget.Toast.makeText(
                                        context,
                                        trEnNow("Mesaj gönderilemedi: ${r.optString("message", "Ağ hatası")}", "Failed to send message: ${r.optString("message", "Network error")}"),
                                        android.widget.Toast.LENGTH_LONG
                                    ).show()
                                }
                            }
                        }
                    },
                    onEditMessage = { msgId, newText ->
                        launchCryptoRefresh { ShadowCoreBridge.editMessage(currentConv.idHex, msgId, newText) }
                    },
                    onSendVoiceNote = { pcm, anon ->
                        launchCryptoRefresh {
                            try {
                                val r = ShadowCoreBridge.sendVoiceNote(currentConv.idHex, pcm, anon)
                                if (r.optString("status") == "error") {
                                    showUserToast(
                                        trEnNow(
                                            "Sesli mesaj gönderilemedi: ${r.optString("message", "Ağ hatası")}",
                                            "Failed to send voice note: ${r.optString("message", "Network error")}"
                                        )
                                    )
                                }
                            } finally {
                                pcm.fill(0)
                            }
                        }
                    },
                    onSendFileBytes = { bytes, filename, caption ->
                        scope.launch {
                            // FAIL-CLOSED ISOLATED CDR (FAZ 4): Stream ALL outgoing attachments through
                            // `isolatedProcess="true"` FD sandbox. NEVER fall back to raw unsanitized bytes!
                            val clean = IsolatedCdrService.sanitizeInIsolatedSandbox(context, bytes, filename)
                            bytes.fill(0)
                            if (clean == null || clean.isEmpty()) {
                                android.os.Handler(android.os.Looper.getMainLooper()).post {
                                    android.widget.Toast.makeText(
                                        context,
                                        trEnNow("Medya CDR güvenlik doğrulamasından geçemedi ve engellendi", "Media failed isolated CDR security verification and was blocked"),
                                        android.widget.Toast.LENGTH_LONG
                                    ).show()
                                }
                                return@launch
                            }
                            launchCryptoRefresh {
                                val r = ShadowCoreBridge.sendFileAttachment(currentConv.idHex, clean, filename, caption, uniform4096 = true)
                                clean.fill(0)
                                if (r.optString("status") == "error") {
                                    android.os.Handler(android.os.Looper.getMainLooper()).post {
                                        android.widget.Toast.makeText(
                                            context,
                                            trEnNow("Dosya gönderilemedi: ${r.optString("message", "Ağ hatası")}", "Failed to send file: ${r.optString("message", "Network error")}"),
                                            android.widget.Toast.LENGTH_LONG
                                        ).show()
                                    }
                                }
                            }
                        }
                    },
                    onSendPoll = { q, opts, multi ->
                        launchCryptoRefresh { ShadowCoreBridge.sendPoll(currentConv.idHex, q, opts, multi) }
                    },
                    onVotePoll = { pollId, selected ->
                        scope.launch {
                            val tally = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.votePoll(currentConv.idHex, pollId, selected)
                            }
                            if (tally != null) pollTallies[pollId] = tally
                            launchCryptoRefresh()
                        }
                    },
                    onSendSharedContact = { name, uri ->
                        launchCryptoRefresh { ShadowCoreBridge.sendSharedContact(currentConv.idHex, name, uri) }
                    },
                    onAcceptInviteFromBubble = { rawUri, _ ->
                        if (rawUri.startsWith(StealthStorageConfig.legacyContactRefPrefix, ignoreCase = true)) {
                            org.shadow.app.security.ClipboardGuard.copySensitive(
                                context,
                                trEnNow("Kişi Doğrulama Parmak İzi", "Contact Verification Fingerprint"),
                                rawUri,
                            )
                            showUserToast(
                                trEnNow(
                                    "Kişi doğrulama referansı panoya kopyalandı. Doğrudan eklemek için kişinin kendi davet bağlantısını kullanın.",
                                    "Contact verification reference copied. To add directly, ask that person for their own invite link."
                                )
                            )
                        } else {
                            handleAcceptPairingUri(rawUri, null, qrVerified = false)
                        }
                    },
                    onReactMessage = { msgId, emoji, remove ->
                        launchCryptoRefresh { ShadowCoreBridge.sendReaction(currentConv.idHex, msgId, emoji, remove) }
                    },
                    onTogglePinMessage = { msgId, pin ->
                        launchCryptoRefresh { ShadowCoreBridge.toggleMessagePinStar(currentConv.idHex, msgId, pinned = pin) }
                    },
                    onToggleStarMessage = { msgId, star ->
                        launchCryptoRefresh { ShadowCoreBridge.toggleMessagePinStar(currentConv.idHex, msgId, starred = star) }
                    },
                    onForwardMessage = { msgId, targetConvHex ->
                        launchCryptoRefresh { ShadowCoreBridge.forwardMessage(currentConv.idHex, msgId, targetConvHex) }
                    },
                    onDeleteMessage = { msgId, forEveryone ->
                        launchCryptoRefresh { ShadowCoreBridge.deleteMessage(currentConv.idHex, msgId, forEveryone) }
                    },
                    onSetDisappearingSecs = { secs ->
                        launchCryptoRefresh {
                            ShadowCoreBridge.setConversationFlags(
                                currentConv.idHex,
                                ttlSecs = secs,
                                clearTtl = (secs == null)
                            )
                        }
                    },
                    onLoadOlderMessages = {
                        loadedMsgLimit += 50
                        launchCryptoRefresh()
                    },
                    hasMoreMessages = activeMessages.size >= loadedMsgLimit,
                    onClearHistory = {
                        launchCryptoRefresh { ShadowCoreBridge.clearConversationHistory(currentConv.idHex) }
                    },
                )
                return@Surface
            }

            // 8. MAIN 5-TAB CONSUMER SHELL (Sohbetler · Durum · Aramalar · Kişiler · Profil)
            val totalUnread = remember(conversations) {
                conversations.filter { !it.archived }.sumOf { it.unreadCount }
            }
            val unviewedStoryContactIds = remember(stories) {
                stories.filter { !it.isSelf && !it.viewed }.mapNotNull { it.authorContactIdHex }.toSet()
            }

            Scaffold(
                bottomBar = {
                    NavigationBar {
                        val tabs = listOf(
                            Triple(0, trEn("Sohbetler", "Chats"), Icons.Rounded.ChatBubble),
                            Triple(1, trEn("Durum", "Status"), Icons.Rounded.AutoStories),
                            Triple(2, trEn("Aramalar", "Calls"), Icons.Rounded.Call),
                            Triple(3, trEn("Kişiler", "Contacts"), Icons.Rounded.People),
                            Triple(4, trEn("Profil", "Profile"), Icons.Rounded.Person),
                        )
                        tabs.forEach { (idx, label, icon) ->
                            NavigationBarItem(
                                selected = selectedTab == idx,
                                onClick = { selectedTab = idx },
                                icon = {
                                    BadgedBox(
                                        badge = {
                                            if (idx == 0 && totalUnread > 0) {
                                                Badge { Text(if (totalUnread > 99) "99+" else "$totalUnread") }
                                            } else if (idx == 1 && unviewedStoryContactIds.isNotEmpty()) {
                                                Badge()
                                            }
                                        }
                                    ) {
                                        Icon(icon, contentDescription = label)
                                    }
                                },
                                label = { Text(label) },
                            )
                        }
                    }
                },
            ) { innerPadding ->
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding),
                ) {
                    // DeviceSecurityShield Active Threat Warning Banner (Accessibility spyware / Screen capture)
                    threatReport?.takeIf { it.hasActiveThreat }?.let { rep ->
                        Surface(
                            color = MaterialTheme.colorScheme.errorContainer,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    Icons.Rounded.Warning,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.error,
                                )
                                Column(modifier = Modifier.padding(start = 10.dp)) {
                                    Text(
                                        text = trEn("Cihaz Güvenlik Uyarısı", "Device Security Warning"),
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.error,
                                        fontSize = 12.sp,
                                    )
                                    val msg = buildString {
                                        if (rep.rootOrTamperDetected) {
                                            append(trEn("Root/sistem müdahalesi algılandı. ", "Root/system tamper detected. "))
                                        }
                                        if (rep.selinuxPermissive) {
                                            append(trEn("SELinux permissive/devre dışı. ", "SELinux permissive/disabled. "))
                                        }
                                        if (rep.debuggerOrFridaDetected) {
                                            append(trEn("Debugger/Frida aktif. ", "Debugger/Frida active. "))
                                        }
                                        if (rep.tracerPidAttached) {
                                            append(trEn("Süreç izleyici (TracerPid) bağlı. ", "Process tracer (TracerPid) attached. "))
                                        }
                                        if (rep.cellularDowngradeSuspected) {
                                            append(trEn("2G/GSM baz istasyonu düşürme şüphesi. ", "2G/GSM cellular downgrade suspected. "))
                                        }
                                        if (rep.suspiciousAccessibilityServices.isNotEmpty()) {
                                            append("${trEn("Erişilebilirlik", "Accessibility")}: ${rep.suspiciousAccessibilityServices.joinToString(", ")}. ")
                                        }
                                        if (rep.externalOrVirtualDisplaysActive) {
                                            append(trEn("Harici/sanal ekran paylaşımı aktif.", "External/virtual screen capture active."))
                                        }
                                    }
                                    Text(msg, fontSize = 11.sp, color = MaterialTheme.colorScheme.onErrorContainer)
                                }
                            }
                        }
                    }

                    if (selfProfile.expertModeEnabled) {
                        ParanoiaHudBanner(hud = networkHud)
                    }

                    SmoothTabTransition(
                        targetState = selectedTab,
                        modifier = Modifier.weight(1f),
                    ) { tabIdx ->
                        when (tabIdx) {
                            0 -> ChatsTabScreen(
                                conversations = conversations,
                                contacts = contacts,
                                customFolders = customFolders,
                                unviewedStoryContactIds = unviewedStoryContactIds,
                                searchHits = searchHits,
                                onOpenConversation = { conv ->
                                    ShadowDebugTrace.ui("ShadowAppRoot", "open_conversation", "isGroup=${conv.isGroup}")
                                    openConv = conv
                                    jumpToMsgIdHex = null
                                    showingChatInfo = false
                                    loadedMsgLimit = 50
                                    launchCryptoRefresh {
                                        ShadowCoreBridge.markConversationRead(conv.idHex)
                                        conv.contactIdHex?.let { cid ->
                                            ShadowCoreBridge.fetchContactAvatarOnDemand(cid)
                                        }
                                        val latestPeerMsg = ShadowCoreBridge.loadMessages(conv.idHex, 0, 10)
                                            .lastOrNull { !it.senderIsSelf }
                                        if (latestPeerMsg != null) {
                                            ShadowCoreBridge.queueReadReceipt(conv.idHex, latestPeerMsg.idHex)
                                        }
                                    }
                                },
                                onOpenSearchHit = { conv, msgIdHex ->
                                    openConv = conv
                                    jumpToMsgIdHex = msgIdHex
                                    showingChatInfo = false
                                    loadedMsgLimit = 100
                                    launchCryptoRefresh { ShadowCoreBridge.markConversationRead(conv.idHex) }
                                },
                                onSearchQuery = { q ->
                                    if (q.length >= 2) {
                                        scope.launch {
                                            searchHits = withContext(ShadowDispatchers.CryptoIo) {
                                                ShadowCoreBridge.searchMessagesHits(q)
                                            }
                                        }
                                    } else {
                                        searchHits = emptyList()
                                    }
                                },
                                onTogglePin = { conv ->
                                    launchCryptoRefresh {
                                        ShadowCoreBridge.setConversationFlags(conv.idHex, pinned = !conv.pinned)
                                    }
                                },
                                onToggleMute = { conv ->
                                    launchCryptoRefresh {
                                        ShadowCoreBridge.setConversationFlags(conv.idHex, muted = !conv.muted)
                                    }
                                },
                                onToggleArchive = { conv ->
                                    launchCryptoRefresh {
                                        ShadowCoreBridge.setConversationFlags(conv.idHex, archived = !conv.archived)
                                    }
                                },
                                onClearConversation = { conv ->
                                    launchCryptoRefresh { ShadowCoreBridge.clearConversationHistory(conv.idHex) }
                                },
                                onDeleteConversation = { conv ->
                                    launchCryptoRefresh { ShadowCoreBridge.deleteConversation(conv.idHex) }
                                },
                                onOpenAddContact = {
                                    selectedTab = 3
                                    openAddContactSheetTrigger = true
                                },
                                onOpenCreateGroup = {
                                    lastCreatedGroupJoinBundle = null
                                    showCreateGroupDialog = true
                                },
                                onOpenCameraStory = { selectedTab = 1 },
                            )

                            1 -> StoriesScreen(
                                selfProfile = selfProfile,
                                stories = stories,
                                onPostStory = { text, palette, photoBytes ->
                                    launchCryptoRefresh {
                                        try {
                                            ShadowCoreBridge.postStory(text, palette, photoBytes)
                                        } finally {
                                            photoBytes?.fill(0)
                                        }
                                    }
                                },
                                onMarkViewed = { storyId ->
                                    launchCryptoRefresh { ShadowCoreBridge.markStoryViewed(storyId) }
                                },
                                onDeleteStory = { storyId ->
                                    launchCryptoRefresh { ShadowCoreBridge.deleteStory(storyId) }
                                },
                                onReplyToStoryAuthor = { authorCid, replyText ->
                                    val dmConv = conversations.firstOrNull { it.contactIdHex == authorCid }
                                    if (dmConv != null) {
                                        launchCryptoRefresh { ShadowCoreBridge.sendText(dmConv.idHex, replyText) }
                                    } else {
                                        showUserToast(trEnNow("Bu kişiyle aktif bir sohbet bulunamadı.", "No active chat found with this contact."))
                                    }
                                },
                            )

                            2 -> CallsHistoryScreen(
                                callLogs = callLogs,
                                contacts = contacts,
                                onStartCall = { cid, ptt ->
                                    val peer = contacts.firstOrNull { it.idHex == cid }
                                    startVoiceCallWithPermissions(
                                        cid,
                                        peer?.displayName ?: trEnNow("Kişi", "Contact"),
                                        peer?.sasFingerprint ?: "🛡️ 🔑 🧭 🦉",
                                        ptt
                                    )
                                },
                                onClearHistory = {
                                    launchCryptoRefresh { ShadowCoreBridge.clearCallLogs() }
                                },
                            )

                            3 -> ContactsScreen(
                                contacts = contacts,
                                selfDisplayName = selfProfile.displayName,
                                generatedInviteBundle = lastContactInviteBundle,
                                pendingCompactInviteCount = pendingCompactInviteCount,
                                onEnsureInvite = { forceNew -> ensureActiveContactInvite(forceNew) },
                                onAcceptInvite = { uri, nick, qr ->
                                    handleAcceptPairingUri(uri, nick.ifBlank { null }, qr)
                                },
                                onOpenChatWithContact = { contact ->
                                    val dm = conversations.firstOrNull { it.contactIdHex == contact.idHex }
                                    if (dm != null) {
                                        openConv = dm
                                        showingChatInfo = false
                                        loadedMsgLimit = 50
                                        launchCryptoRefresh()
                                    } else {
                                        showUserToast(trEnNow("Bu kişiyle sohbet bulunamadı.", "Chat not found for this contact."))
                                    }
                                },
                                onOpenContactInfo = { contact ->
                                    val dm = conversations.firstOrNull { it.contactIdHex == contact.idHex }
                                    if (dm != null) {
                                        openConv = dm
                                        showingChatInfo = true
                                        launchCryptoRefresh()
                                    } else {
                                        showUserToast(trEnNow("Kişi bilgisi bulunamadı.", "Contact info not found."))
                                    }
                                },
                                onStartVoiceCall = { cid ->
                                    val peer = contacts.firstOrNull { it.idHex == cid }
                                    startVoiceCallWithPermissions(
                                        cid,
                                        peer?.displayName ?: trEnNow("Kişi", "Contact"),
                                        peer?.sasFingerprint ?: "🛡️ 🔑 🧭 🦉",
                                        false
                                    )
                                },
                                openAddSheetInitially = openAddContactSheetTrigger,
                                onConsumeAddSheetTrigger = { openAddContactSheetTrigger = false },
                            )

                            else -> ProfileAndSettingsScreen(
                                selfProfile = selfProfile,
                                selfAvatarBytes = selfAvatarBytes,
                                inviteBundle = lastContactInviteBundle,
                                starredMessages = starredMessages,
                                folders = customFolders,
                                blockedContacts = contacts.filter { it.blocked },
                                storageStats = storageStats,
                                subPageKey = profileSubPageKey,
                                onSubPageKeyChange = { profileSubPageKey = it },
                                onUpdateProfile = { name, bio, handle, avatar, theme, accent, scale, expert, camo, ttl, clearTtl, voiceAnon ->
                                    launchCryptoRefresh {
                                        ShadowCoreBridge.updateSelfProfile(
                                            displayName = name,
                                            bio = bio,
                                            handle = handle,
                                            avatarBytes = avatar,
                                            themeMode = theme,
                                            accentPalette = accent,
                                            fontScale = scale,
                                            expertModeEnabled = expert,
                                            camouflageMode = camo,
                                            defaultDisappearingSecs = ttl,
                                            clearDisappearing = clearTtl,
                                            voiceAnonymizerDefault = voiceAnon,
                                        )
                                    }
                                },
                                onUpdateBehaviorPrefs = { hidePrev, vib, lockSecs ->
                                    launchCryptoRefresh {
                                        ShadowCoreBridge.updateSelfProfile(
                                            hideNotificationPreviews = hidePrev,
                                            callVibrationEnabled = vib,
                                            autoLockTimeoutSecs = lockSecs,
                                        )
                                    }
                                },
                                onUpdateLanguage = { lang ->
                                    CurrentShadowLang = lang
                                    launchCryptoRefresh {
                                        ShadowCoreBridge.updateSelfProfile(languageCode = lang)
                                    }
                                },
                                onEnsureInvite = { forceNew -> ensureActiveContactInvite(forceNew) },
                                onOpenQrScanner = { openScannerDirectlyFromProfile = true },
                                onOpenSavedMessages = {
                                    val saved = conversations.firstOrNull { it.isSavedMessages }
                                    if (saved != null) {
                                        openConv = saved
                                        showingChatInfo = false
                                        loadedMsgLimit = 50
                                        launchCryptoRefresh { ShadowCoreBridge.markConversationRead(saved.idHex) }
                                    }
                                },
                                onOpenConversationById = { convId ->
                                    val target = conversations.firstOrNull { it.idHex == convId }
                                    if (target != null) {
                                        openConv = target
                                        showingChatInfo = false
                                        loadedMsgLimit = 50
                                        launchCryptoRefresh { ShadowCoreBridge.markConversationRead(target.idHex) }
                                    }
                                },
                                onSaveFolders = { nextFolders ->
                                    launchCryptoRefresh { ShadowCoreBridge.saveChatFolders(nextFolders) }
                                },
                                onUnblockContact = { cid ->
                                    launchCryptoRefresh { ShadowCoreBridge.setContactBlocked(cid, false) }
                                },
                                onOpenExpertNetworkSettings = { expertOverlay = ExpertOverlay.NetworkSettings },
                                onOpenExpertOmegaShield = { expertOverlay = ExpertOverlay.OmegaShield },
                                onRefreshAppState = { launchCryptoRefresh() },
                                onLockAppNow = { VaultSessionManager.lockAndZeroizeImmediately(context) },
                                onEmergencyResetConfirmed = {
                                    VaultSessionManager.triggerEmergencyPanicWipeAsync(context)
                                },
                            )
                        }
                    }
                }
            }

            if (openScannerDirectlyFromProfile) {
                org.shadow.app.ui.components.QrCodeScannerOverlay(
                    title = trEnNow("QR Kodunu Tara", "Scan QR Code"),
                    onPasteLinkManually = {
                        openScannerDirectlyFromProfile = false
                        selectedTab = 3
                        openAddContactSheetTrigger = true
                    },
                    onQrScanned = { rawScanned ->
                        openScannerDirectlyFromProfile = false
                        handleAcceptPairingUri(rawScanned, null, qrVerified = true)
                    },
                    onDismiss = { openScannerDirectlyFromProfile = false },
                )
            }

            if (showCreateGroupDialog) {
                CreateOrJoinGroupDialog(
                    lastCreatedJoinBundle = lastCreatedGroupJoinBundle,
                    onCreateGroup = { title, desc ->
                        scope.launch {
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.createGroup(title, desc)
                            }
                            if (resp.optString("status") == "ok") {
                                val gid = resp.optJSONObject("data")?.optString("group_id", "").orEmpty()
                                if (gid.isNotBlank()) {
                                    lastCreatedGroupJoinBundle = withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.createGroupJoinLinkBundle(gid, 86_400L, 25)
                                    }
                                }
                                showUserToast(trEnNow("✓ '$title' grubu oluşturuldu!", "✓ Group '$title' created!"))
                                launchCryptoRefresh()
                            } else {
                                showUserToast(trEnNow("Grup oluşturulamadı: ${resp.optString("message")}", "Failed to create group: ${resp.optString("message")}"))
                            }
                        }
                    },
                    onJoinGroupViaLink = { uri ->
                        handleAcceptPairingUri(uri, null, qrVerified = false)
                    },
                    onDismiss = {
                        showCreateGroupDialog = false
                        lastCreatedGroupJoinBundle = null
                    },
                )
            }
        }
    }
    }
}
