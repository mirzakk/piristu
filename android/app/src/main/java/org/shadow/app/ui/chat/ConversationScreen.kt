package org.shadow.app.ui.chat

import org.shadow.app.ui.trEnNow

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Forward
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.Reply
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AttachFile
import androidx.compose.material.icons.rounded.BarChart
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.EmojiEmotions
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.RecordVoiceOver
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.StarBorder
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.DisposableEffect
import org.shadow.app.service.IsolatedCdrService
import org.shadow.app.ui.LocalShadowLang
import org.shadow.app.ui.trEn
import org.shadow.app.ui.trEnLang
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiContact
import org.shadow.app.bridge.UiConversation
import org.shadow.app.bridge.UiMessage
import org.shadow.app.bridge.UiPollTally
import org.shadow.app.hardware.AudioCbrEngine
import org.shadow.app.hardware.VoiceCaptureHandle
import org.shadow.app.security.ClipboardGuard
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.components.AnimatedSmoothBar
import org.shadow.app.ui.components.DeliveryTickIcon
import org.shadow.app.ui.components.RamCameraRedactionOverlay
import org.shadow.app.ui.components.ShadowAvatar
import org.shadow.app.ui.components.formatDurationSecs
import org.shadow.app.ui.components.formatReadableBytes
import org.shadow.app.ui.components.formatTimeLabel
import org.shadow.app.ui.components.springPressScale
import org.shadow.app.ui.security.SecureInAppQwertyKeyboard
import org.shadow.app.ui.theme.LocalShadowColors
import org.shadow.app.runBestEffort

private val QuickEmojis = listOf("👍", "❤️", "😂", "😮", "😢", "🙏")
private val ComposerEmojis = listOf("😀", "😂", "❤️", "👍", "🔥", "🎉", "🙏", "😎", "🤔", "👏", "💯", "✨")
private const val MAX_ATTACHMENT_READ_BYTES = 64 * 1024 * 1024

/**
 * Full-Featured Modern Consumer Chat Screen (WhatsApp / Signal / Telegram UX).
 *
 * - Default fluid system keyboard + 1-tap `🛡️` built-in zero-log secure keyboard toggle.
 * - Clean bubbles with swipe-right to reply & long-press floating emoji + action sheet.
 * - Interactive Voice Note player (`1x / 1.5x / 2x`), Image preview lightbox, File cards,
 *   Live Polls, Shared Contact cards, and 1-tap Group Invite cards.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun ConversationScreen(
    conversation: UiConversation,
    messages: List<UiMessage>,
    allConversations: List<UiConversation>,
    contacts: List<UiContact>,
    pollTallies: Map<String, UiPollTally>,
    subtitleText: String,
    defaultVoiceAnonymizer: Boolean,
    useSecureKeyboardDefault: Boolean = true,
    allowPlaintextExport: Boolean = false,
    pendingSmpQuestion: String? = null,
    jumpToMessageIdHex: String? = null,
    onConsumeJumpToMessage: () -> Unit = {},
    onRespondSmpInline: (answer: String) -> Unit = {},
    onBack: () -> Unit,
    onOpenChatInfo: () -> Unit,
    onStartVoiceCall: () -> Unit,
    onStartGroupPtt: () -> Unit,
    onSendGroupPttPcm: (ShortArray?) -> Unit = {},
    onGenerateShareInviteUri: suspend () -> String? = { null },
    onDraftChanged: (String?) -> Unit = {},
    onSendText: (text: String, replyToId: String?) -> Unit,
    onEditMessage: (msgId: String, newText: String) -> Unit,
    onSendVoiceNote: (pcmSamples: ShortArray, anonymize: Boolean) -> Unit,
    onSendFileBytes: (bytes: ByteArray, filename: String, caption: String?) -> Unit,
    onSendPoll: (question: String, options: List<String>, multiSelect: Boolean) -> Unit,
    onVotePoll: (pollIdHex: String, selected: List<Int>) -> Unit,
    onSendSharedContact: (displayName: String, inviteUri: String) -> Unit,
    onAcceptInviteFromBubble: (uri: String, isGroup: Boolean) -> Unit,
    onReactMessage: (msgId: String, emoji: String, remove: Boolean) -> Unit,
    onTogglePinMessage: (msgId: String, pin: Boolean) -> Unit,
    onToggleStarMessage: (msgId: String, star: Boolean) -> Unit,
    onForwardMessage: (msgId: String, targetConvIdHex: String) -> Unit,
    onDeleteMessage: (msgId: String, forEveryone: Boolean) -> Unit,
    onSetDisappearingSecs: (Long?) -> Unit,
    onLoadOlderMessages: () -> Unit = {},
    hasMoreMessages: Boolean = false,
    onClearHistory: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ext = LocalShadowColors.current
    val currentLang = LocalShadowLang.current
    val listState = rememberLazyListState()

    var draft by remember(conversation.idHex) { mutableStateOf(conversation.draftText ?: "") }
    var lastTypingSent by remember(conversation.idHex) { mutableStateOf(false) }
    LaunchedEffect(draft, conversation.idHex) {
        val nowTyping = draft.isNotBlank() && !conversation.isSavedMessages
        if (nowTyping != lastTypingSent) {
            delay(if (nowTyping) 350L else 150L)
            lastTypingSent = nowTyping
            withContext(ShadowDispatchers.CryptoIo) {
                ShadowCoreBridge.queueTyping(conversation.idHex, nowTyping)
            }
        }
    }
    // Live open-chat read receipt: whenever a new peer message arrives while viewing this chat,
    // immediately queue an encrypted Read Receipt so the peer sees the blue double-tick live!
    val latestPeerMsgId = messages.lastOrNull { !it.senderIsSelf }?.idHex
    LaunchedEffect(conversation.idHex, latestPeerMsgId) {
        if (!latestPeerMsgId.isNullOrBlank() && !conversation.isSavedMessages) {
            withContext(ShadowDispatchers.CryptoIo) {
                ShadowCoreBridge.queueReadReceipt(conversation.idHex, latestPeerMsgId)
            }
        }
    }
    // User choice #3: Built-in Zero-Log Private Keyboard ON by default in all chats!
    var useSecureKeyboard by remember(useSecureKeyboardDefault) { mutableStateOf(useSecureKeyboardDefault) }
    var showEmojiBar by remember { mutableStateOf(false) }
    var groupPttActive by remember { mutableStateOf(false) }
    var groupPttTalking by remember { mutableStateOf(false) }
    var groupPttCaptureHandle by remember { mutableStateOf<VoiceCaptureHandle?>(null) }
    var showRamCamera by remember { mutableStateOf(false) }
    var replyToMsg by remember { mutableStateOf<UiMessage?>(null) }
    var editingMsg by remember { mutableStateOf<UiMessage?>(null) }
    var pendingSaveFileMsg by remember { mutableStateOf<UiMessage?>(null) }
    var pendingQuarantineExportMsg by remember { mutableStateOf<UiMessage?>(null) }
    // In-App RAM-Only Zero-Export Document/File Viewer (`User choice #3`: locked `/Downloads` export!)
    var inAppDocPreviewTitle by remember { mutableStateOf<String?>(null) }
    var inAppDocPreviewText by remember { mutableStateOf<String?>(null) }
    // Pre-Send Live OPSEC Warning confirmation (`FAZ 6`)
    var pendingOpsecText by remember { mutableStateOf<String?>(null) }
    var pendingOpsecWarnings by remember { mutableStateOf<List<String>>(emptyList()) }
    val decodedImages = remember { mutableStateMapOf<String, Bitmap>() }
    val decodedImageOrder = remember(conversation.idHex) { ArrayDeque<String>() }
    val snackbarHostState = remember { SnackbarHostState() }
    var smpInlineAnswer by remember { mutableStateOf("") }
    var showConfirmClearDialog by remember { mutableStateOf(false) }
    var lightboxMessage by remember { mutableStateOf<UiMessage?>(null) }

    androidx.activity.compose.BackHandler(enabled = !showRamCamera && lightboxMessage == null && inAppDocPreviewTitle == null) {
        onDraftChanged(draft.trim().takeIf { it.isNotEmpty() })
        onBack()
    }

    var hasAudioPerm by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val audioPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        hasAudioPerm = it
    }

    // Start/stop Group PTT audio playout whenever Group PTT mode toggles!
    LaunchedEffect(groupPttActive, conversation.groupIdHex) {
        val gid = conversation.groupIdHex
        if (groupPttActive && !gid.isNullOrBlank()) {
            AudioCbrEngine.startGroupPttPlayoutLoop(scope, gid)
        } else {
            AudioCbrEngine.stopGroupPttPlayoutLoop()
        }
    }

    // PRT-16 FIX: Only auto-scroll when the NEWEST message ID changes (never when loading older messages!)
    val newestMsgId = messages.lastOrNull()?.idHex
    LaunchedEffect(newestMsgId) {
        if (messages.isNotEmpty() && jumpToMessageIdHex == null) {
            runBestEffort { listState.animateScrollToItem(messages.lastIndex) }
        }
    }

    // PRT-16 FIX: Jump directly to target message from Global Encrypted Search!
    LaunchedEffect(jumpToMessageIdHex, messages) {
        val targetId = jumpToMessageIdHex
        if (!targetId.isNullOrBlank() && messages.isNotEmpty()) {
            val idx = messages.indexOfFirst { it.idHex == targetId }
            if (idx >= 0) {
                runBestEffort { listState.animateScrollToItem(idx) }
                onConsumeJumpToMessage()
            }
        }
    }

    // Top-bar menus & search
    var overflowExpanded by remember { mutableStateOf(false) }
    var searchInChatOpen by remember { mutableStateOf(false) }
    var searchInChatQuery by remember { mutableStateOf("") }

    // Sheets & Dialogs
    var showAttachSheet by remember { mutableStateOf(false) }
    var showPollBuilder by remember { mutableStateOf(false) }
    var showShareContactPicker by remember { mutableStateOf(false) }
    var showDisappearingDialog by remember { mutableStateOf(false) }
    var actionSheetMsg by remember { mutableStateOf<UiMessage?>(null) }
    var forwardSourceMsg by remember { mutableStateOf<UiMessage?>(null) }

    // Voice note recorder state
    var isRecordingVoice by remember { mutableStateOf(false) }
    var recordingElapsedSecs by remember { mutableIntStateOf(0) }
    var anonymizeVoiceNote by remember { mutableStateOf(defaultVoiceAnonymizer) }
    var voiceCaptureHandle by remember { mutableStateOf<VoiceCaptureHandle?>(null) }

    // Voice note interactive playback state
    var playingMsgId by remember { mutableStateOf<String?>(null) }
    var playbackProgress by remember { mutableFloatStateOf(0f) }
    var playbackSpeed by remember { mutableFloatStateOf(1.0f) }
    var stopPlaybackFn by remember { mutableStateOf<(() -> Unit)?>(null) }

    // VLN-28 FIX: Cleanly release active voice playback/recording & in-RAM decrypted chat Bitmaps on exit!
    DisposableEffect(conversation.idHex) {
        onDispose {
            stopPlaybackFn?.invoke()
            stopPlaybackFn = null
            voiceCaptureHandle?.cancelAndDiscard()
            voiceCaptureHandle = null
            groupPttCaptureHandle?.cancelAndDiscard()
            groupPttCaptureHandle = null
            AudioCbrEngine.stopGroupPttPlayoutLoop()
            val toRecycle = decodedImages.values.toList()
            decodedImages.clear()
            decodedImageOrder.clear()
            toRecycle.forEach { runBestEffort { if (!it.isRecycled) it.recycle() } }
        }
    }

    val localPollSelections = remember { mutableStateMapOf<String, List<Int>>() }

    LaunchedEffect(isRecordingVoice) {
        if (isRecordingVoice) {
            recordingElapsedSecs = 0
            while (isRecordingVoice) {
                delay(1000L)
                recordingElapsedSecs += 1
            }
        }
    }

    // Real Android Photo Picker (auto-CDR + Anti-PRNU in Rust!)
    val imagePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val pair = withContext(Dispatchers.IO) {
                    runCatching {
                        val fname = resolveDisplayFilename(context, uri) ?: "fotograf.png"
                        val bytes = context.contentResolver.openInputStream(uri)?.use { stream ->
                            readBoundedAttachmentBytes(stream, MAX_ATTACHMENT_READ_BYTES)
                        }
                        fname to bytes
                    }.getOrNull()
                }
                val bytes = pair?.second
                if (bytes == null) {
                    android.widget.Toast.makeText(
                        context,
                        trEnNow("Fotoğraf okunamadı veya 64 MB sınırını aşıyor", "Photo could not be read or exceeds 64 MB limit"),
                        android.widget.Toast.LENGTH_LONG
                    ).show()
                } else {
                    onSendFileBytes(bytes, pair.first, null)
                }
            }
        }
    }

    // Real Android File/Document Picker
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val pair = withContext(Dispatchers.IO) {
                    runCatching {
                        val fname = resolveDisplayFilename(context, uri) ?: "belge.txt"
                        val bytes = context.contentResolver.openInputStream(uri)?.use { stream ->
                            readBoundedAttachmentBytes(stream, MAX_ATTACHMENT_READ_BYTES)
                        }
                        fname to bytes
                    }.getOrNull()
                }
                val bytes = pair?.second
                if (bytes == null) {
                    android.widget.Toast.makeText(
                        context,
                        trEnNow("Dosya okunamadı veya 64 MB sınırını aşıyor", "File could not be read or exceeds 64 MB limit"),
                        android.widget.Toast.LENGTH_LONG
                    ).show()
                } else {
                    onSendFileBytes(bytes, pair.first, null)
                }
            }
        }
    }

    // Real Decrypted File Export Launcher (saves verified attachment bytes to Downloads)
    val saveFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { destUri ->
        VaultSessionManager.markSystemPickerFinished()
        val target = pendingSaveFileMsg
        pendingSaveFileMsg = null
        if (destUri != null && target != null) {
            scope.launch {
                val ok = withContext(ShadowDispatchers.CryptoIo) {
                    val bytes = ShadowCoreBridge.downloadAttachmentByMessageIdBytes(conversation.idHex, target.idHex)
                    if (bytes != null) {
                        try {
                            runCatching {
                                context.contentResolver.openOutputStream(destUri)?.use { out ->
                                    out.write(bytes)
                                } != null
                            }.getOrDefault(false)
                        } finally {
                            bytes.fill(0)
                        }
                    } else false
                }
                snackbarHostState.showSnackbar(
                    if (ok) trEnLang(currentLang, "✓ Dosya kaydedildi.", "✓ File saved.")
                    else trEnLang(currentLang, "Dosya çözülemedi veya kaydedilemedi.", "File could not be decrypted or saved.")
                )
            }
        }
    }

    if (showRamCamera) {
        RamCameraRedactionOverlay(
            onExportSanitizedPng = { bytes, filename ->
                showRamCamera = false
                onSendFileBytes(bytes, filename, null)
            },
            onDismiss = { showRamCamera = false },
        )
        return
    }

    // Lazily decode & cache CDR-verified image bitmaps purely in volatile RAM (bounded LRU 24 + isolated CDR!)
    LaunchedEffect(messages) {
        messages.filter { it.kind == "image" && it.attachmentManifestJson != null && !decodedImages.containsKey(it.idHex) }
            .forEach { imgMsg ->
                val bmp = withContext(ShadowDispatchers.CryptoIo) {
                    val bytes = ShadowCoreBridge.downloadAttachmentByMessageIdBytes(conversation.idHex, imgMsg.idHex)
                    // FAIL-CLOSED ISOLATED CDR (FAZ 4): NEVER pass raw untrusted bytes to Skia BitmapFactory!
                    val safeBytes = if (bytes != null) {
                        val clean = IsolatedCdrService.sanitizeInIsolatedSandbox(context, bytes, imgMsg.filename ?: "img.png")
                        bytes.fill(0)
                        clean
                    } else null
                    safeBytes?.let {
                        val decoded = runCatching { BitmapFactory.decodeByteArray(it, 0, it.size) }.getOrNull()
                        it.fill(0)
                        decoded
                    }
                }
                if (bmp != null) {
                    val activeLightboxId = lightboxMessage?.idHex
                    while (decodedImages.size >= 24) {
                        val victimKey = decodedImageOrder.firstOrNull { it != activeLightboxId } ?: break
                        decodedImageOrder.remove(victimKey)
                        decodedImages.remove(victimKey)
                    }
                    decodedImageOrder.remove(imgMsg.idHex)
                    decodedImageOrder.addLast(imgMsg.idHex)
                    decodedImages[imgMsg.idHex] = bmp
                }
            }
    }

    val pinnedMessage = remember(messages) { messages.lastOrNull { it.pinned } }
    val visibleMessages = remember(messages, searchInChatQuery) {
        if (searchInChatQuery.isBlank()) messages
        else messages.filter {
            it.text.contains(searchInChatQuery, ignoreCase = true) ||
                (it.filename?.contains(searchInChatQuery, ignoreCase = true) == true)
        }
    }

    fun commitSendDraft(clean: String) {
        ShadowDebugTrace.ui("ConversationScreen", "send_message", "isEdit=${editingMsg != null} chars=${clean.length}")
        val editTarget = editingMsg
        if (editTarget != null) {
            onEditMessage(editTarget.idHex, clean)
            editingMsg = null
        } else {
            onSendText(clean, replyToMsg?.idHex)
            replyToMsg = null
        }
        draft = ""
        onDraftChanged(null)
    }

    fun submitDraft() {
        val clean = draft.trim()
        if (clean.isEmpty()) return
        scope.launch {
            val warnings = withContext(ShadowDispatchers.CryptoIo) {
                ShadowCoreBridge.auditTextOpsecWarnings(clean)
            }
            if (warnings.isNotEmpty()) {
                pendingOpsecText = clean
                pendingOpsecWarnings = warnings
            } else {
                commitSendDraft(clean)
            }
        }
    }

    Scaffold(
        containerColor = ext.chatCanvas,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
                navigationIcon = {
                    IconButton(onClick = {
                        onDraftChanged(draft.trim().takeIf { it.isNotEmpty() })
                        onBack()
                    }) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = trEnNow("Geri", "Back"))
                    }
                },
                title = {
                    if (searchInChatOpen) {
                        OutlinedTextField(
                            value = searchInChatQuery,
                            onValueChange = { searchInChatQuery = it },
                            placeholder = { Text(trEnNow("Sohbette ara...", "Search in chat...")) },
                            singleLine = true,
                            shape = RoundedCornerShape(22.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(onClick = onOpenChatInfo),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            ShadowAvatar(
                                name = conversation.title,
                                size = 40.dp,
                                isSavedMessages = conversation.isSavedMessages,
                                isGroup = conversation.isGroup,
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (conversation.isSavedMessages) trEnNow("Kayıtlı Mesajlar", "Saved Messages") else conversation.title,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    style = MaterialTheme.typography.titleMedium,
                                )
                                Text(
                                    text = subtitleText,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = ext.mutedText,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                },
                actions = {
                    if (searchInChatOpen) {
                        IconButton(onClick = {
                            searchInChatOpen = false
                            searchInChatQuery = ""
                        }) {
                            Icon(Icons.Rounded.Close, contentDescription = trEnNow("Kapat", "Close"))
                        }
                    } else {
                        if (!conversation.isSavedMessages) {
                            if (conversation.isGroup) {
                                IconButton(onClick = {
                                    if (!groupPttActive && !hasAudioPerm) {
                                        audioPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                        return@IconButton
                                    }
                                    groupPttActive = !groupPttActive
                                    if (groupPttActive) onStartGroupPtt()
                                }) {
                                    Icon(
                                        Icons.Rounded.RecordVoiceOver,
                                        contentDescription = trEnNow("Grup Telsizi", "Group Walkie-Talkie"),
                                        tint = if (groupPttActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                                    )
                                }
                            } else {
                                IconButton(onClick = onStartVoiceCall) {
                                    Icon(Icons.Rounded.Call, contentDescription = trEnNow("Sesli Ara", "Voice Call"))
                                }
                            }
                        }
                        Box {
                            IconButton(onClick = { overflowExpanded = true }) {
                                Icon(Icons.Rounded.MoreVert, contentDescription = trEnNow("Menü", "Menu"))
                            }
                            DropdownMenu(
                                expanded = overflowExpanded,
                                onDismissRequest = { overflowExpanded = false },
                            ) {
                                DropdownMenuItem(
                                    text = { Text(trEnNow("Sohbet Bilgisi & Medya", "Chat Info & Media")) },
                                    onClick = {
                                        overflowExpanded = false
                                        onOpenChatInfo()
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text(trEnNow("Sohbet İçi Ara", "Search in Chat")) },
                                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                                    onClick = {
                                        overflowExpanded = false
                                        searchInChatOpen = true
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text(trEnNow("Kaybolan Mesajlar", "Disappearing Messages")) },
                                    leadingIcon = { Icon(Icons.Rounded.Timer, contentDescription = null) },
                                    onClick = {
                                        overflowExpanded = false
                                        showDisappearingDialog = true
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text(trEnNow("Sohbeti Temizle", "Clear Chat"), color = MaterialTheme.colorScheme.error) },
                                    leadingIcon = {
                                        Icon(
                                            Icons.Rounded.DeleteOutline,
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.error,
                                        )
                                    },
                                    onClick = {
                                        overflowExpanded = false
                                        showConfirmClearDialog = true
                                    },
                                )
                            }
                        }
                    }
                },
            )
        },
        bottomBar = {
            Surface(color = MaterialTheme.colorScheme.surface, tonalElevation = 3.dp) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    // Reply / Edit active preview banner with smooth slide+fade animation
                    val bannerMsg = editingMsg ?: replyToMsg
                    AnimatedVisibility(
                        visible = bannerMsg != null,
                        enter = expandVertically() + fadeIn(),
                        exit = shrinkVertically() + fadeOut(),
                    ) {
                        if (bannerMsg != null) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(MaterialTheme.colorScheme.surfaceVariant)
                                    .padding(horizontal = 14.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .width(3.dp)
                                        .height(34.dp)
                                        .background(MaterialTheme.colorScheme.primary, RoundedCornerShape(2.dp))
                                )
                                Spacer(modifier = Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = if (editingMsg != null) trEnNow("Mesajı Düzenle", "Edit Message") else bannerMsg.senderName,
                                        color = MaterialTheme.colorScheme.primary,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 12.sp,
                                    )
                                    Text(
                                        text = bannerMsg.text.ifBlank { bannerMsg.filename ?: trEnNow("Medya", "Media") },
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = ext.mutedText,
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        replyToMsg = null
                                        editingMsg = null
                                    },
                                    modifier = Modifier.size(28.dp),
                                ) {
                                    Icon(Icons.Rounded.Close, contentDescription = trEnNow("İptal", "Cancel"), modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }

                    // Quick Emoji Drawer with smooth animation
                    AnimatedVisibility(
                        visible = showEmojiBar,
                        enter = expandVertically() + fadeIn(),
                        exit = shrinkVertically() + fadeOut(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceEvenly,
                        ) {
                            ComposerEmojis.forEach { emoji ->
                                Text(
                                    text = emoji,
                                    fontSize = 22.sp,
                                    modifier = Modifier
                                        .clickable { draft += emoji }
                                        .padding(4.dp),
                                )
                            }
                        }
                    }

                    // Group Push-to-Talk Walkie-Talkie Interactive Live Bar
                    AnimatedVisibility(
                        visible = conversation.isGroup && groupPttActive,
                        enter = expandVertically() + fadeIn(),
                        exit = shrinkVertically() + fadeOut(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f))
                                .padding(horizontal = 14.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(Icons.Rounded.RecordVoiceOver, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                Text(
                                    text = if (groupPttTalking) trEnNow("Grup Telsizi · Yayın Açık", "Group Walkie-Talkie · Live") else trEnNow("Grup Telsizi · Dinlemede", "Group Walkie-Talkie · Listening"),
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.sp,
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        if (!hasAudioPerm) {
                                            audioPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                            return@Button
                                        }
                                        groupPttTalking = !groupPttTalking
                                        if (groupPttTalking) {
                                            groupPttCaptureHandle = AudioCbrEngine.captureVoiceNotePcm(scope, maxSeconds = 4) { pcm ->
                                                onSendGroupPttPcm(pcm)
                                                groupPttTalking = false
                                            }
                                        } else {
                                            groupPttCaptureHandle?.finishAndSend()
                                            groupPttCaptureHandle = null
                                        }
                                    },
                                    shape = RoundedCornerShape(12.dp),
                                ) {
                                    Text(if (groupPttTalking) trEnNow("Durdur", "Stop") else trEnNow("Bas Konuş", "Push to Talk"), fontSize = 12.sp)
                                }
                                IconButton(onClick = {
                                    groupPttCaptureHandle?.cancelAndDiscard()
                                    groupPttCaptureHandle = null
                                    groupPttActive = false
                                    groupPttTalking = false
                                }) {
                                    Icon(Icons.Rounded.Close, contentDescription = trEnNow("Telsizi kapat", "Close walkie-talkie"))
                                }
                            }
                        }
                    }

                    if (isRecordingVoice) {
                        // Live Voice Note Recording Bar (WhatsApp style)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(10.dp)
                                        .clip(CircleShape)
                                        .background(ext.dangerRed)
                                )
                                Text(
                                    text = formatDurationSecs(recordingElapsedSecs.toLong()),
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 16.sp,
                                )
                                FilterChip(
                                    selected = anonymizeVoiceNote,
                                    onClick = { anonymizeVoiceNote = !anonymizeVoiceNote },
                                    label = { Text(trEnNow("Ses Gizle", "Mask Voice"), fontSize = 11.sp) },
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton(onClick = {
                                    isRecordingVoice = false
                                    voiceCaptureHandle?.cancelAndDiscard()
                                    voiceCaptureHandle = null
                                }) { Text(trEnNow("İptal", "Cancel"), color = ext.dangerRed) }
                                Button(
                                    onClick = {
                                        isRecordingVoice = false
                                        val handle = voiceCaptureHandle
                                        voiceCaptureHandle = null
                                        if (handle != null) {
                                            handle.finishAndSend()
                                        }
                                    },
                                    shape = CircleShape,
                                ) {
                                    Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = trEnNow("Gönder", "Send"))
                                }
                            }
                        }
                    } else {
                        // Standard Fluid Composer Bar (+ Attach, Emoji, Input, Optional 🛡️ Secure Keyboard, Send / Mic)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 8.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            IconButton(onClick = { showAttachSheet = true }) {
                                Icon(Icons.Rounded.Add, contentDescription = trEnNow("Ekle", "Add"))
                            }
                            IconButton(onClick = { showEmojiBar = !showEmojiBar }) {
                                Icon(Icons.Rounded.EmojiEmotions, contentDescription = "Emoji")
                            }

                            OutlinedTextField(
                                value = draft,
                                onValueChange = { draft = it },
                                readOnly = useSecureKeyboard,
                                placeholder = { Text(trEnNow("Mesaj yazın...", "Type a message...")) },
                                maxLines = 4,
                                shape = RoundedCornerShape(24.dp),
                                trailingIcon = {
                                    IconButton(onClick = { useSecureKeyboard = !useSecureKeyboard }) {
                                        Icon(
                                            imageVector = Icons.Rounded.Shield,
                                            contentDescription = trEnNow("Gizli Klavye", "Secure Keyboard"),
                                            tint = if (useSecureKeyboard) MaterialTheme.colorScheme.primary else ext.mutedText,
                                            modifier = Modifier.size(20.dp),
                                        )
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            )

                            val fabInteraction = remember { MutableInteractionSource() }
                            Surface(
                                shape = CircleShape,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier
                                    .size(46.dp)
                                    .springPressScale(fabInteraction, 0.90f)
                                    .clickable(interactionSource = fabInteraction, indication = null) {
                                        if (draft.isNotBlank()) {
                                            submitDraft()
                                        } else {
                                            if (!hasAudioPerm) {
                                                audioPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                                return@clickable
                                            }
                                            isRecordingVoice = true
                                            voiceCaptureHandle = AudioCbrEngine.captureVoiceNotePcm(
                                                scope = scope,
                                                maxSeconds = 60,
                                                onComplete = { pcm ->
                                                    isRecordingVoice = false
                                                    voiceCaptureHandle = null
                                                    if (pcm.isNotEmpty()) {
                                                        onSendVoiceNote(pcm, anonymizeVoiceNote)
                                                    }
                                                },
                                            )
                                        }
                                    },
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        imageVector = if (draft.isNotBlank()) Icons.AutoMirrored.Rounded.Send else Icons.Rounded.Mic,
                                        contentDescription = if (draft.isNotBlank()) trEnNow("Gönder", "Send") else trEnNow("Sesli Mesaj", "Voice Message"),
                                        tint = MaterialTheme.colorScheme.onPrimary,
                                    )
                                }
                            }
                        }
                    }

                    AnimatedVisibility(
                        visible = useSecureKeyboard,
                        enter = expandVertically() + fadeIn(),
                        exit = shrinkVertically() + fadeOut(),
                    ) {
                        org.shadow.app.ui.components.SecureInternalKeyboard(
                            onCharPressed = { ch -> draft += ch },
                            onBackspace = { draft = draft.dropLast(1) },
                            onClearAll = { draft = "" },
                            onSubmit = { submitDraft() },
                            submitLabel = trEnNow("Gönder", "Send"),
                        )
                    }
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            // PRT-30 FIX: Show incoming ZK-SMP verification question banner right inside chat!
            if (!pendingSmpQuestion.isNullOrBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = trEn("🛡️ Güvenlik Doğrulama Sorusu: $pendingSmpQuestion", "🛡️ Verification Question: $pendingSmpQuestion"),
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            OutlinedTextField(
                                value = smpInlineAnswer,
                                onValueChange = { smpInlineAnswer = it },
                                placeholder = { Text(trEn("Gizli cevabı girin...", "Enter shared answer..."), fontSize = 12.sp) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            Button(
                                onClick = {
                                    if (smpInlineAnswer.isNotBlank()) {
                                        onRespondSmpInline(smpInlineAnswer.trim())
                                        smpInlineAnswer = ""
                                    }
                                },
                            ) { Text(trEn("Doğrula", "Verify"), fontSize = 12.sp) }
                        }
                    }
                }
                HorizontalDivider(color = ext.subtleDivider.copy(alpha = 0.5f))
            }

            // Pinned Message Banner (click jumps directly to pinned message!)
            if (pinnedMessage != null) {
                Surface(
                    color = MaterialTheme.colorScheme.surface,
                    tonalElevation = 1.dp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            val idx = visibleMessages.indexOfFirst { it.idHex == pinnedMessage.idHex }
                            if (idx >= 0) {
                                scope.launch { listState.animateScrollToItem(idx) }
                            }
                        },
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(
                            Icons.Rounded.PushPin,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp),
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = trEnNow("Sabitlenen Mesaj", "Pinned Message"),
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Text(
                                text = pinnedMessage.text.ifBlank { pinnedMessage.filename ?: trEnNow("Medya", "Media") },
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
                HorizontalDivider(color = ext.subtleDivider.copy(alpha = 0.5f))
            }

            // Messages Stream with LazyListState auto-scroll, jump-to-reply, and older-page loader!
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (hasMoreMessages) {
                    item(key = "load_more_header") {
                        Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            TextButton(onClick = onLoadOlderMessages) {
                                Text(trEnNow("Daha eski mesajları yükle", "Load older messages"))
                            }
                        }
                    }
                }
                items(visibleMessages, key = { it.idHex }) { msg ->
                    val isPlaying = playingMsgId == msg.idHex
                    val pollTally = pollTallies[msg.idHex]
                    ModernMessageBubble(
                        msg = msg,
                        decodedBitmap = decodedImages[msg.idHex],
                        showSenderName = conversation.isGroup && !msg.senderIsSelf,
                        isPlayingVoice = isPlaying,
                        voiceProgress = if (isPlaying) playbackProgress else 0f,
                        voiceSpeed = playbackSpeed,
                        pollTally = pollTally,
                        localPollChoice = localPollSelections[msg.idHex] ?: pollTally?.selfSelected.orEmpty(),
                        onSwipeReply = { replyToMsg = msg },
                        onOpenMenu = { actionSheetMsg = msg },
                        onToggleVoicePlay = {
                            if (isPlaying) {
                                stopPlaybackFn?.invoke()
                                stopPlaybackFn = null
                                playingMsgId = null
                                playbackProgress = 0f
                            } else {
                                stopPlaybackFn?.invoke()
                                playingMsgId = msg.idHex
                                playbackProgress = 0f
                                // PRT-12 FIX: Never fabricate fake silent audio on download failure — show real Snackbar error!
                                scope.launch {
                                    val realPcm = withContext(ShadowDispatchers.CryptoIo) {
                                        msg.attachmentManifestJson?.let {
                                            ShadowCoreBridge.downloadVoiceNotePcm(it)
                                        }
                                    }
                                    if (realPcm == null || realPcm.isEmpty()) {
                                        playingMsgId = null
                                        playbackProgress = 0f
                                        snackbarHostState.showSnackbar(
                                            trEnLang(
                                                currentLang,
                                                "Sesli mesaj indirilemedi veya çözülemedi.",
                                                "Voice note could not be downloaded or decoded."
                                            )
                                        )
                                        return@launch
                                    }
                                    stopPlaybackFn = AudioCbrEngine.playVoiceNotePcm(
                                        scope = scope,
                                        pcmSamples = realPcm,
                                        speedMultiplier = playbackSpeed,
                                        onProgress = { p -> playbackProgress = p },
                                        onCompleted = {
                                            realPcm.fill(0)
                                            playingMsgId = null
                                            playbackProgress = 0f
                                        },
                                        context = context,
                                        speedProvider = { playbackSpeed },
                                    )
                                }
                            }
                        },
                        onCycleVoiceSpeed = {
                            playbackSpeed = when (playbackSpeed) {
                                1.0f -> 1.5f
                                1.5f -> 2.0f
                                else -> 1.0f
                            }
                        },
                        onOpenImage = { lightboxMessage = msg },
                        onDownloadFile = {
                            val isQuarantinedRaw = !msg.cdrVerified && isQuarantinedBinaryMime(msg.attachmentMime)
                            if (allowPlaintextExport) {
                                if (isQuarantinedRaw) {
                                    pendingQuarantineExportMsg = msg
                                } else {
                                    pendingSaveFileMsg = msg
                                    VaultSessionManager.markSystemPickerLaunched()
                                    saveFileLauncher.launch(msg.filename ?: "dosya.bin")
                                }
                            } else {
                                // User choice #3: Zero-Export In-App RAM-Only Viewer (NEVER writes plaintext to /Downloads!)
                                scope.launch {
                                    val bytes = withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.downloadAttachmentByMessageIdBytes(conversation.idHex, msg.idHex)
                                    }
                                    if (bytes == null) {
                                        snackbarHostState.showSnackbar(trEnLang(currentLang, "Dosya şifresi çözülemedi.", "File could not be decrypted."))
                                    } else {
                                        val fname = msg.filename ?: trEnNow("belge", "document")
                                        val preview = try {
                                            val isText = fname.endsWith(".txt", true) || fname.endsWith(".md", true) || fname.endsWith(".json", true) || bytes.take(256).all { it in 9..13 || it in 32..126 }
                                            if (isText) {
                                                String(bytes.copyOf(bytes.size.coerceAtMost(16_384)), Charsets.UTF_8)
                                            } else {
                                                trEnLang(
                                                    currentLang,
                                                    "🛡️ Sıfır-Dışa-Aktarım Koruması Aktif\n\nDosya: $fname (${formatReadableBytes(bytes.size.toLong())})\nBu dosya yalnızca şifreli kasa belleğinde doğrulandı (BLAKE3 Merkle ✓). Dışa aktarma (/Downloads) güvenlik amacıyla varsayılan olarak kilitlidir; gerekirse Ayarlar > Gizlilik bölümünden açabilirsiniz.",
                                                    "🛡️ Zero-Export Protection Active\n\nFile: $fname (${formatReadableBytes(bytes.size.toLong())})\nVerified in volatile vault RAM (BLAKE3 Merkle ✓). Plaintext /Downloads export is locked by default; unlock in Settings > Privacy if needed."
                                                )
                                            }
                                        } finally {
                                            bytes.fill(0)
                                        }
                                        inAppDocPreviewTitle = fname
                                        inAppDocPreviewText = preview
                                    }
                                }
                            }
                        },
                        onJumpToReply = { targetId ->
                            val idx = visibleMessages.indexOfFirst { it.idHex == targetId }
                            if (idx >= 0) scope.launch { listState.animateScrollToItem(idx) }
                        },
                        onToggleReactionPill = { emoji ->
                            val selfAlreadyReacted = emoji in msg.selfReactions
                            onReactMessage(msg.idHex, emoji, selfAlreadyReacted)
                        },
                        onVotePollOption = { optIdx ->
                            val current = localPollSelections[msg.idHex] ?: pollTally?.selfSelected.orEmpty()
                            val next = if (msg.pollMultiSelect) {
                                if (optIdx in current) current - optIdx else current + optIdx
                            } else {
                                listOf(optIdx)
                            }
                            localPollSelections[msg.idHex] = next
                            onVotePoll(msg.idHex, next)
                        },
                        onTapCardAction = { uri, isGroup -> onAcceptInviteFromBubble(uri, isGroup) },
                    )
                }
            }
        }
    }

    // Long-Press Message Action Sheet + Floating Emoji Reaction Strip
    actionSheetMsg?.let { target ->
        ModalBottomSheet(
            onDismissRequest = { actionSheetMsg = null },
            sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                ) {
                    QuickEmojis.forEach { emoji ->
                        val alreadyHas = emoji in target.selfReactions
                        Surface(
                            shape = CircleShape,
                            color = if (alreadyHas) MaterialTheme.colorScheme.primary.copy(alpha = 0.25f) else MaterialTheme.colorScheme.surfaceVariant,
                            modifier = Modifier.clickable {
                                onReactMessage(target.idHex, emoji, alreadyHas)
                                actionSheetMsg = null
                            },
                        ) {
                            Text(emoji, fontSize = 24.sp, modifier = Modifier.padding(10.dp))
                        }
                    }
                }
                HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))

                ListItem(
                    headlineContent = { Text(trEnNow("Yanıtla", "Reply")) },
                    leadingContent = { Icon(Icons.AutoMirrored.Rounded.Reply, contentDescription = null) },
                    modifier = Modifier.clickable {
                        replyToMsg = target
                        actionSheetMsg = null
                    },
                )
                if (target.text.isNotBlank()) {
                    ListItem(
                        headlineContent = { Text(trEnNow("Kopyala", "Copy")) },
                        leadingContent = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        modifier = Modifier.clickable {
                            ClipboardGuard.copySensitive(
                                context = context,
                                label = trEnNow("Mesaj", "Message"),
                                secretText = target.text,
                            )
                            actionSheetMsg = null
                        },
                    )
                }
                ListItem(
                    headlineContent = { Text(trEnNow("İlet", "Forward")) },
                    leadingContent = { Icon(Icons.AutoMirrored.Rounded.Forward, contentDescription = null) },
                    modifier = Modifier.clickable {
                        forwardSourceMsg = target
                        actionSheetMsg = null
                    },
                )
                ListItem(
                    headlineContent = { Text(if (target.starred) trEnNow("Yıldızı Kaldır", "Unstar") else trEnNow("Yıldızla", "Star")) },
                    leadingContent = {
                        Icon(if (target.starred) Icons.Rounded.Star else Icons.Rounded.StarBorder, contentDescription = null)
                    },
                    modifier = Modifier.clickable {
                        onToggleStarMessage(target.idHex, !target.starred)
                        actionSheetMsg = null
                    },
                )
                ListItem(
                    headlineContent = { Text(if (target.pinned) trEnNow("Sabitlemeyi Kaldır", "Unpin") else trEnNow("Sabitle", "Pin")) },
                    leadingContent = { Icon(Icons.Rounded.PushPin, contentDescription = null) },
                    modifier = Modifier.clickable {
                        onTogglePinMessage(target.idHex, !target.pinned)
                        actionSheetMsg = null
                    },
                )
                if (target.senderIsSelf && target.kind == "text") {
                    ListItem(
                        headlineContent = { Text(trEnNow("Düzenle", "Edit")) },
                        leadingContent = { Icon(Icons.Rounded.Edit, contentDescription = null) },
                        modifier = Modifier.clickable {
                            editingMsg = target
                            draft = target.text
                            actionSheetMsg = null
                        },
                    )
                }
                ListItem(
                    headlineContent = { Text(trEnNow("Benden Sil", "Delete for Me"), color = MaterialTheme.colorScheme.error) },
                    leadingContent = {
                        Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                    },
                    modifier = Modifier.clickable {
                        onDeleteMessage(target.idHex, false)
                        actionSheetMsg = null
                    },
                )
                if (target.senderIsSelf) {
                    ListItem(
                        headlineContent = { Text(trEnNow("Herkesten Sil", "Delete for Everyone"), color = MaterialTheme.colorScheme.error) },
                        leadingContent = {
                            Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                        },
                        modifier = Modifier.clickable {
                            onDeleteMessage(target.idHex, true)
                            actionSheetMsg = null
                        },
                    )
                }
            }
        }
    }

    // `+` Attachment Sheet (Photo, File, Poll, Contact Card, Disappearing Timer)
    if (showAttachSheet) {
        ModalBottomSheet(
            onDismissRequest = { showAttachSheet = false },
            sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp),
            ) {
                Text(
                    text = trEnNow("Paylaş", "Share"),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                ListItem(
                    headlineContent = { Text(trEnNow("RAM Kamera + Yüz Sansürleme", "RAM Camera + Face Redaction")) },
                    supportingContent = { Text(trEnNow("Galeriye kaydetmeden çekin ve hassas alanları karartın", "Capture without saving to Gallery and black out sensitive regions")) },
                    leadingContent = { Icon(Icons.Rounded.CameraAlt, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAttachSheet = false
                        showRamCamera = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Fotoğraf ve Galeri", "Photo & Gallery")) },
                    supportingContent = { Text(trEnNow("Konum ve kamera izleri otomatik temizlenir", "Location & camera PRNU fingerprints are automatically scrubbed")) },
                    leadingContent = { Icon(Icons.Rounded.Image, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAttachSheet = false
                        VaultSessionManager.markSystemPickerLaunched()
                        imagePicker.launch("image/*")
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Belge / Dosya", "Document / File")) },
                    leadingContent = { Icon(Icons.Rounded.AttachFile, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAttachSheet = false
                        VaultSessionManager.markSystemPickerLaunched()
                        filePicker.launch(arrayOf("*/*"))
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Anket Oluştur", "Create Poll")) },
                    leadingContent = { Icon(Icons.Rounded.BarChart, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAttachSheet = false
                        showPollBuilder = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Kişi Kartı Paylaş", "Share Contact Card")) },
                    leadingContent = { Icon(Icons.Rounded.Person, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAttachSheet = false
                        showShareContactPicker = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Kaybolan Mesaj Süresi", "Disappearing Messages")) },
                    leadingContent = { Icon(Icons.Rounded.Timer, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAttachSheet = false
                        showDisappearingDialog = true
                    },
                )
            }
        }
    }

    // Poll Builder Dialog (supports 2..6 dynamic options with live validation!)
    if (showPollBuilder) {
        var q by remember { mutableStateOf("") }
        val optionsList = remember { mutableStateListOf("", "", "") }
        var multi by remember { mutableStateOf(false) }
        val validOpts = optionsList.map { it.trim() }.filter { it.isNotEmpty() }

        AlertDialog(
            onDismissRequest = { showPollBuilder = false },
            title = { Text(trEnNow("Yeni Anket", "New Poll"), fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = q,
                        onValueChange = { q = it },
                        label = { Text(trEnNow("Soru", "Question")) },
                        placeholder = { Text(trEnNow("Örn. Akşam nerede buluşalım?", "e.g., Where should we meet tonight?")) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    optionsList.forEachIndexed { idx, value ->
                        OutlinedTextField(
                            value = value,
                            onValueChange = { optionsList[idx] = it },
                            label = {
                                Text(
                                    if (idx < 2) trEnNow("${idx + 1}. Seçenek", "Option ${idx + 1}")
                                    else trEnNow("${idx + 1}. Seçenek (İsteğe bağlı)", "Option ${idx + 1} (Optional)")
                                )
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    if (optionsList.size < 6) {
                        TextButton(
                            onClick = { optionsList.add("") },
                            modifier = Modifier.align(Alignment.Start),
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(trEnNow("Seçenek Ekle (${optionsList.size}/6)", "Add Option (${optionsList.size}/6)"))
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(trEnNow("Birden fazla seçime izin ver", "Allow multiple choices"), style = MaterialTheme.typography.bodySmall)
                        Switch(checked = multi, onCheckedChange = { multi = it })
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = q.trim().isNotEmpty() && validOpts.size >= 2,
                    onClick = {
                        onSendPoll(q.trim(), validOpts, multi)
                        showPollBuilder = false
                    },
                ) { Text(trEnNow("Anketi Gönder", "Send Poll")) }
            },
            dismissButton = {
                TextButton(onClick = { showPollBuilder = false }) { Text(trEnNow("İptal", "Cancel")) }
            },
        )
    }

    // Forward Message Conversation Picker
    forwardSourceMsg?.let { src ->
        ModalBottomSheet(
            onDismissRequest = { forwardSourceMsg = null },
            sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp),
            ) {
                Text(
                    text = trEnNow("Şuraya İlet...", "Forward to..."),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                allConversations.forEach { targetConv ->
                    ListItem(
                        headlineContent = { Text(targetConv.title, fontWeight = FontWeight.Medium) },
                        leadingContent = {
                            ShadowAvatar(
                                name = targetConv.title,
                                size = 40.dp,
                                isSavedMessages = targetConv.isSavedMessages,
                                isGroup = targetConv.isGroup,
                            )
                        },
                        modifier = Modifier.clickable {
                            onForwardMessage(src.idHex, targetConv.idHex)
                            forwardSourceMsg = null
                        },
                    )
                }
            }
        }
    }

    // Share Contact Card Picker
    if (showShareContactPicker) {
        ModalBottomSheet(
            onDismissRequest = { showShareContactPicker = false },
            sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp),
            ) {
                Text(
                    text = trEnNow("Paylaşılacak Kişi", "Share Contact"),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Kendi Davet Kartımı Paylaş", "Share My Invite Card"), fontWeight = FontWeight.SemiBold) },
                    supportingContent = { Text(trEnNow("Tek kullanımlık şifreli davet bağlantısı oluşturur", "Generates a one-time encrypted invite link")) },
                    leadingContent = { Icon(Icons.Rounded.Person, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showShareContactPicker = false
                        scope.launch {
                            val realInvite = onGenerateShareInviteUri()
                            if (!realInvite.isNullOrBlank()) {
                                onSendSharedContact(trEnNow("Benim Davet Kartım", "My Invite Card"), realInvite)
                            }
                        }
                    },
                )
                HorizontalDivider()
                if (contacts.isNotEmpty()) {
                    contacts.filter { !it.blocked }.forEach { c ->
                        ListItem(
                            headlineContent = { Text(c.displayName, fontWeight = FontWeight.Medium) },
                            supportingContent = { Text(c.sasFingerprint.take(28)) },
                            leadingContent = { ShadowAvatar(name = c.displayName, size = 40.dp) },
                            modifier = Modifier.clickable {
                                showShareContactPicker = false
                                // FAZ 6 FIX: Share the SELECTED contact's own SAS verification reference (NEVER spoof a self-invite under their name!)
                                val contactRef = "${org.shadow.app.security.StealthStorageConfig.legacyContactRefPrefix}${c.idHex.take(16)}?sas=${c.sasFingerprint}"
                                onSendSharedContact(c.displayName, contactRef)
                            },
                        )
                    }
                }
            }
        }
    }

    // Disappearing Messages Timer Dialog
    if (showDisappearingDialog) {
        val options = listOf(
            null to trEnNow("Kapalı", "Off"),
            86_400L to trEnNow("24 Saat", "24 Hours"),
            604_800L to trEnNow("7 Gün", "7 Days"),
            7_776_000L to trEnNow("90 Gün", "90 Days"),
        )
        AlertDialog(
            onDismissRequest = { showDisappearingDialog = false },
            title = { Text(trEnNow("Kaybolan Mesajlar", "Disappearing Messages"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = trEnNow("Seçilen süre sonunda bu sohbetteki yeni mesajlar ve medyalar otomatik silinir.", "New messages and media in this chat will automatically delete after the selected duration."),
                        style = MaterialTheme.typography.bodySmall,
                        color = ext.mutedText,
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    options.forEach { (secs, label) ->
                        val selected = conversation.disappearingSecs == secs
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable {
                                    onSetDisappearingSecs(secs)
                                    showDisappearingDialog = false
                                }
                                .padding(horizontal = 10.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(label, fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal)
                            if (selected) {
                                Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showDisappearingDialog = false }) { Text(trEnNow("Kapat", "Close")) }
            },
        )
    }

    if (showConfirmClearDialog) {
        AlertDialog(
            onDismissRequest = { showConfirmClearDialog = false },
            title = { Text(trEn("Sohbet Geçmişini Temizle?", "Clear Chat History?"), fontWeight = FontWeight.Bold) },
            text = { Text(trEn("Bu sohbetteki tüm yerel mesajlar ve önbellekteki medyalar silinecektir.", "All local messages and cached media in this chat will be deleted.")) },
            confirmButton = {
                Button(onClick = {
                    showConfirmClearDialog = false
                    onClearHistory()
                }) { Text(trEn("Temizle", "Clear")) }
            },
            dismissButton = {
                TextButton(onClick = { showConfirmClearDialog = false }) { Text(trEn("İptal", "Cancel")) }
            },
        )
    }

    pendingQuarantineExportMsg?.let { qMsg ->
        AlertDialog(
            onDismissRequest = { pendingQuarantineExportMsg = null },
            title = {
                Text(
                    trEnLang(
                        currentLang,
                        "⚠️ Karantina Dosyası Dışa Aktarımı",
                        "⚠️ Quarantined Raw Binary Export"
                    )
                )
            },
            text = {
                Text(
                    trEnLang(
                        currentLang,
                        "Bu dosya (${qMsg.filename ?: "dosya.bin"}) üstveri, dosya adı, zaman damgası ve bilinen hata ayıklama yollarından temizlendi ancak çalıştırılabilir veya ham ikili formatında.\n\nUygulama bu dosyayı asla otomatik açmaz veya çalıştırmaz. Yalnızca kaynağına %100 güveniyorsanız dışa aktarın.",
                        "This file (${qMsg.filename ?: "dosya.bin"}) was scrubbed of metadata, filename, timestamps, and debug paths, but remains a raw binary container.\n\nThis app never auto-opens or executes files. Export only if you fully trust the sender."
                    )
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingQuarantineExportMsg = null
                        pendingSaveFileMsg = qMsg
                        VaultSessionManager.markSystemPickerLaunched()
                        saveFileLauncher.launch(qMsg.filename ?: "dosya.bin")
                    },
                ) {
                    Text(trEnLang(currentLang, "Yine de Dışa Aktar", "Export Anyway"))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingQuarantineExportMsg = null }) {
                    Text(trEnLang(currentLang, "İptal", "Cancel"))
                }
            },
        )
    }

    // Full-Screen Photo Preview Lightbox (displays real decoded CDR-clean bitmap!)
    lightboxMessage?.let { imgMsg ->
        val bmp = decodedImages[imgMsg.idHex]
        AlertDialog(
            onDismissRequest = { lightboxMessage = null },
            title = { Text(imgMsg.filename ?: trEnNow("Fotoğraf", "Photo"), fontWeight = FontWeight.SemiBold) },
            text = {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(240.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant),
                        contentAlignment = Alignment.Center,
                    ) {
                        if (bmp != null && !bmp.isRecycled) {
                            Image(
                                bitmap = bmp.asImageBitmap(),
                                contentDescription = imgMsg.filename ?: trEnNow("Fotoğraf", "Photo"),
                                contentScale = ContentScale.Fit,
                                modifier = Modifier.fillMaxSize(),
                            )
                        } else {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(Icons.Rounded.Image, contentDescription = null, modifier = Modifier.size(54.dp), tint = MaterialTheme.colorScheme.primary)
                                Spacer(modifier = Modifier.height(8.dp))
                                Text(imgMsg.filename ?: trEnNow("Fotoğraf", "Photo"), fontWeight = FontWeight.Medium)
                                if (imgMsg.attachmentSizeBytes > 0) {
                                    Text(formatReadableBytes(imgMsg.attachmentSizeBytes), style = MaterialTheme.typography.bodySmall, color = ext.mutedText)
                                }
                            }
                        }
                    }
                    if (imgMsg.text.isNotBlank()) {
                        Text(imgMsg.text, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            },
            confirmButton = {
                if (allowPlaintextExport) {
                    TextButton(onClick = {
                        pendingSaveFileMsg = imgMsg
                        VaultSessionManager.markSystemPickerLaunched()
                        saveFileLauncher.launch(imgMsg.filename ?: "fotograf.png")
                    }) { Text(trEnNow("Kaydet", "Save")) }
                } else {
                    Text(
                        text = trEn("🛡️ Dışa Aktarım Kilitli", "🛡️ Export Locked"),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(end = 8.dp),
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { lightboxMessage = null }) { Text(trEnNow("Kapat", "Close")) }
            },
        )
    }

    // In-App Zero-Export RAM-Only Document Viewer Dialog (User choice #3!)
    if (inAppDocPreviewTitle != null && inAppDocPreviewText != null) {
        AlertDialog(
            onDismissRequest = {
                inAppDocPreviewTitle = null
                inAppDocPreviewText = null
            },
            title = { Text("📄 ${inAppDocPreviewTitle!!}", fontWeight = FontWeight.Bold) },
            text = {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text(inAppDocPreviewText!!, style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    inAppDocPreviewTitle = null
                    inAppDocPreviewText = null
                }) { Text(trEn("Kapat & RAM'den Sil", "Close & Scrub RAM")) }
            },
        )
    }

    // Pre-Send Live OPSEC Warning Dialog (catches GPS coords, phone numbers, emails, canary watermarks!)
    if (pendingOpsecText != null) {
        AlertDialog(
            onDismissRequest = {
                pendingOpsecText = null
                pendingOpsecWarnings = emptyList()
            },
            title = { Text(trEn("⚠️ OPSEC Veri Sızıntısı Uyarısı", "⚠️ OPSEC Leak Warning"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        trEn(
                            "Göndermek üzere olduğunuz metinde kimlik/konum ifşa edebilecek öğeler algılandı:",
                            "Potential identity/location leaks detected in your draft before sending:"
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    pendingOpsecWarnings.forEach { w ->
                        Text("• $w", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    val textToSend = pendingOpsecText!!
                    pendingOpsecText = null
                    pendingOpsecWarnings = emptyList()
                    commitSendDraft(textToSend)
                }) { Text(trEn("Yine de Gönder", "Send Anyway")) }
            },
            dismissButton = {
                TextButton(onClick = {
                    pendingOpsecText = null
                    pendingOpsecWarnings = emptyList()
                }) { Text(trEn("Düzenle", "Edit")) }
            },
        )
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ModernMessageBubble(
    msg: UiMessage,
    decodedBitmap: Bitmap?,
    showSenderName: Boolean,
    isPlayingVoice: Boolean,
    voiceProgress: Float,
    voiceSpeed: Float,
    pollTally: UiPollTally?,
    localPollChoice: List<Int>,
    onSwipeReply: () -> Unit,
    onOpenMenu: () -> Unit,
    onToggleVoicePlay: () -> Unit,
    onCycleVoiceSpeed: () -> Unit,
    onOpenImage: () -> Unit,
    onDownloadFile: () -> Unit,
    onJumpToReply: (String) -> Unit = {},
    onToggleReactionPill: (String) -> Unit = {},
    onVotePollOption: (Int) -> Unit,
    onTapCardAction: (uri: String, isGroup: Boolean) -> Unit,
) {
    val ext = LocalShadowColors.current
    val bubbleBg = if (msg.senderIsSelf) ext.outgoingBubble else ext.incomingBubble
    val bubbleText = if (msg.senderIsSelf) ext.outgoingBubbleText else ext.incomingBubbleText
    val bubbleShape = RoundedCornerShape(
        topStart = 18.dp,
        topEnd = 18.dp,
        bottomStart = if (msg.senderIsSelf) 18.dp else 4.dp,
        bottomEnd = if (msg.senderIsSelf) 4.dp else 18.dp,
    )
    var swipedAlready by remember(msg.idHex) { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .pointerInput(msg.idHex) {
                detectHorizontalDragGestures(
                    onDragEnd = { swipedAlready = false },
                    onHorizontalDrag = { _, dragAmount ->
                        if (dragAmount > 28f && !swipedAlready) {
                            swipedAlready = true
                            onSwipeReply()
                        }
                    },
                )
            },
        horizontalAlignment = if (msg.senderIsSelf) Alignment.End else Alignment.Start,
    ) {
        Surface(
            shape = bubbleShape,
            color = bubbleBg,
            tonalElevation = if (msg.senderIsSelf) 0.dp else 1.dp,
            modifier = Modifier
                .widthIn(min = 90.dp, max = 304.dp)
                .combinedClickable(
                    onClick = {
                        when (msg.kind) {
                            "image" -> onOpenImage()
                            "file" -> onDownloadFile()
                            "poll" -> {} // Poll options handle their own vote clicks cleanly!
                            else -> onOpenMenu() // Opens full emoji reaction picker & action menu!
                        }
                    },
                    onLongClick = onOpenMenu,
                ),
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                if (showSenderName) {
                    Text(
                        text = msg.senderName,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp,
                    )
                }

                if (!msg.replyPreview.isNullOrBlank()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color.Black.copy(alpha = 0.14f))
                            .clickable { msg.replyToIdHex?.let(onJumpToReply) }
                            .padding(horizontal = 8.dp, vertical = 5.dp),
                    ) {
                        Text(
                            text = msg.replyPreview,
                            color = bubbleText.copy(alpha = 0.85f),
                            fontSize = 12.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                when (msg.kind) {
                    "voice_note" -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Surface(
                                shape = CircleShape,
                                color = bubbleText.copy(alpha = 0.18f),
                                modifier = Modifier
                                    .size(38.dp)
                                    .clickable(onClick = onToggleVoicePlay),
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        imageVector = if (isPlayingVoice) Icons.Rounded.Pause else Icons.Rounded.PlayArrow,
                                        contentDescription = trEnNow("Oynat", "Play"),
                                        tint = bubbleText,
                                    )
                                }
                            }
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(2.dp),
                                    modifier = Modifier.height(22.dp),
                                ) {
                                    val bars = if (msg.waveformPeaks.isNotEmpty()) msg.waveformPeaks.take(22)
                                    else listOf(40, 120, 190, 90, 170, 220, 140, 80, 160, 210, 130, 70, 150, 110)
                                    bars.forEachIndexed { idx, peak ->
                                        val frac = (idx + 1).toFloat() / bars.size.toFloat()
                                        val played = isPlayingVoice && frac <= voiceProgress
                                        Box(
                                            modifier = Modifier
                                                .width(3.dp)
                                                .height(((peak / 255f) * 20f).coerceAtLeast(4f).dp)
                                                .clip(RoundedCornerShape(2.dp))
                                                .background(
                                                    if (played) bubbleText else bubbleText.copy(alpha = 0.42f)
                                                )
                                        )
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = formatDurationSecs((msg.voiceDurationMs / 1000L).coerceAtLeast(1L)),
                                        color = bubbleText.copy(alpha = 0.8f),
                                        fontSize = 11.sp,
                                    )
                                    Text(
                                        text = "${voiceSpeed}x",
                                        color = bubbleText,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(6.dp))
                                            .background(bubbleText.copy(alpha = 0.16f))
                                            .clickable(onClick = onCycleVoiceSpeed)
                                            .padding(horizontal = 6.dp, vertical = 1.dp),
                                    )
                                }
                            }
                        }
                    }

                    "image" -> {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(172.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(Color.Black.copy(alpha = 0.18f))
                                .clickable(onClick = onOpenImage),
                            contentAlignment = Alignment.Center,
                        ) {
                            if (decodedBitmap != null && !decodedBitmap.isRecycled) {
                                Image(
                                    bitmap = decodedBitmap.asImageBitmap(),
                                    contentDescription = msg.filename ?: trEnNow("Fotoğraf", "Photo"),
                                    contentScale = ContentScale.Crop,
                                    modifier = Modifier.fillMaxSize(),
                                )
                            } else {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Icon(Icons.Rounded.Image, contentDescription = null, tint = bubbleText, modifier = Modifier.size(36.dp))
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Text(msg.filename ?: trEnNow("Fotoğraf", "Photo"), color = bubbleText, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                                }
                            }
                        }
                        if (msg.text.isNotBlank()) {
                            Text(msg.text, color = bubbleText, style = MaterialTheme.typography.bodyMedium)
                        }
                    }

                    "file" -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(Color.Black.copy(alpha = 0.12f))
                                .clickable(onClick = onDownloadFile)
                                .padding(10.dp),
                        ) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = bubbleText.copy(alpha = 0.18f),
                                modifier = Modifier.size(40.dp),
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(Icons.AutoMirrored.Rounded.InsertDriveFile, contentDescription = null, tint = bubbleText)
                                }
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = msg.filename ?: trEnNow("Dosya", "File"),
                                    color = bubbleText,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = if (msg.attachmentSizeBytes > 0) formatReadableBytes(msg.attachmentSizeBytes) else trEnNow("Belge", "Document"),
                                    color = bubbleText.copy(alpha = 0.78f),
                                    fontSize = 11.sp,
                                )
                                val badgeText = when {
                                    msg.cdrVerified -> trEnNow("✓ Derin CDR Temizlendi", "✓ Deep CDR Reconstructed")
                                    isQuarantinedBinaryMime(msg.attachmentMime) -> trEnNow(
                                        "⚠️ Karantina (Üstveri/Ad/Zaman Temizlendi — Ham İkili)",
                                        "⚠️ Quarantine (Metadata/Name/Time Scrubbed — Raw Binary)"
                                    )
                                    else -> trEnNow(
                                        "🛡️ Derin Üstveri & Makro Temizlendi",
                                        "🛡️ Deep Metadata & Macro Scrubbed"
                                    )
                                }
                                Text(
                                    text = badgeText,
                                    color = bubbleText.copy(alpha = 0.85f),
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                        if (msg.text.isNotBlank()) {
                            Text(msg.text, color = bubbleText, style = MaterialTheme.typography.bodyMedium)
                        }
                    }

                    "poll" -> {
                        Text(
                            text = "📊 ${msg.text}",
                            color = bubbleText,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        val totalVotes = (pollTally?.totalVotes ?: localPollChoice.size).coerceAtLeast(0)
                        msg.pollOptions.forEachIndexed { idx, optLabel ->
                            val count = pollTally?.optionCounts?.getOrNull(idx)
                                ?: if (idx in localPollChoice) 1 else 0
                            val ratio = if (totalVotes > 0) count.toFloat() / totalVotes.toFloat() else 0f
                            val selected = idx in localPollChoice
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(bubbleText.copy(alpha = if (selected) 0.20f else 0.10f))
                                    .clickable { onVotePollOption(idx) }
                                    .padding(horizontal = 10.dp, vertical = 7.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = if (selected) "✓ $optLabel" else optLabel,
                                        color = bubbleText,
                                        fontSize = 13.sp,
                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
                                    )
                                    Text(
                                        text = "$count",
                                        color = bubbleText.copy(alpha = 0.85f),
                                        fontSize = 12.sp,
                                    )
                                }
                                AnimatedSmoothBar(
                                    targetProgress = ratio,
                                    color = bubbleText,
                                    trackColor = bubbleText.copy(alpha = 0.2f),
                                    height = 5.dp,
                                )
                            }
                        }
                        Text(
                            text = trEnNow("$totalVotes oy · ${if (msg.pollMultiSelect) "Çoklu seçim" else "Tek seçim"}", "$totalVotes votes · ${if (msg.pollMultiSelect) "Multiple choice" else "Single choice"}"),
                            color = bubbleText.copy(alpha = 0.72f),
                            fontSize = 11.sp,
                        )
                    }

                    "shared_contact" -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            ShadowAvatar(name = msg.sharedContactName ?: trEnNow("Kişi", "Contact"), size = 38.dp)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(msg.sharedContactName ?: trEnNow("Kişi Kartı", "Contact Card"), color = bubbleText, fontWeight = FontWeight.Bold)
                                Text(trEnNow("Paylaşılan kişi", "Shared contact"), color = bubbleText.copy(alpha = 0.75f), fontSize = 11.sp)
                            }
                        }
                        if (!msg.sharedContactUri.isNullOrBlank()) {
                            OutlinedButton(
                                onClick = { onTapCardAction(msg.sharedContactUri, false) },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(trEnNow("Kişiyi Ekle", "Add Contact"), color = bubbleText)
                            }
                        }
                    }

                    "group_invite" -> {
                        Text(
                            text = "👥 ${msg.groupInviteTitle ?: trEnNow("Grup Daveti", "Group Invite")}",
                            color = bubbleText,
                            fontWeight = FontWeight.Bold,
                        )
                        if (!msg.groupInviteUri.isNullOrBlank()) {
                            OutlinedButton(
                                onClick = { onTapCardAction(msg.groupInviteUri, true) },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(trEnNow("Gruba Katıl", "Join Group"), color = bubbleText)
                            }
                        }
                    }

                    else -> {
                        Text(
                            text = msg.text,
                            color = bubbleText,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }

                // Compact Bottom Metadata Row (Star, Edited, Time, Delivery Ticks)
                Row(
                    modifier = Modifier.align(Alignment.End),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    if (msg.starred) {
                        Icon(Icons.Rounded.Star, contentDescription = null, tint = Color(0xFFFBBF24), modifier = Modifier.size(13.dp))
                    }
                    if (msg.edited) {
                        Text(trEnNow("düzenlendi", "edited"), color = bubbleText.copy(alpha = 0.7f), fontSize = 10.sp)
                    }
                    Text(
                        text = msg.timestampLabel.ifBlank { formatTimeLabel(msg.createdAtUnix) },
                        color = bubbleText.copy(alpha = 0.72f),
                        fontSize = 10.sp,
                    )
                    if (msg.senderIsSelf) {
                        DeliveryTickIcon(state = msg.deliveryState, tintDefault = bubbleText)
                    }
                }
            }
        }

        // Interactive Reaction Pills below bubble (tap removes your reaction!)
        if (msg.reactions.isNotEmpty()) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.padding(top = 2.dp),
            ) {
                msg.reactions.groupingBy { it }.eachCount().forEach { (emoji, count) ->
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surface,
                        shadowElevation = 1.dp,
                        modifier = Modifier.clickable { onToggleReactionPill(emoji) },
                    ) {
                        Text(
                            text = if (count > 1) "$emoji $count" else emoji,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        )
                    }
                }
            }
        }
    }
}

private fun readBoundedAttachmentBytes(stream: java.io.InputStream, maxBytes: Int): ByteArray? {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(16_384)
    var total = 0
    try {
        while (true) {
            val n = stream.read(buf)
            if (n <= 0) break
            total += n
            if (total > maxBytes) return null
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    } finally {
        buf.fill(0)
    }
}

private fun isQuarantinedBinaryMime(mime: String?): Boolean {
    val m = mime?.lowercase() ?: return true
    return m == "application/octet-stream" ||
        m.contains("x-dosexec") ||
        m.contains("x-elf") ||
        m.contains("android.package-archive") ||
        m.contains("x-mach-binary")
}

private fun resolveDisplayFilename(context: Context, uri: android.net.Uri): String? {
    return runCatching {
        val cursor = context.contentResolver.query(uri, null, null, null, null) ?: return@runCatching null
        try {
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) cursor.getString(idx) else null
        } finally {
            cursor.close()
        }
    }.getOrNull()
}
