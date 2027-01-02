package org.shadow.app.ui.chat

import org.shadow.app.ui.trEnNow

import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Favorite
import androidx.compose.material.icons.rounded.FavoriteBorder
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.NotificationsOff
import androidx.compose.material.icons.rounded.PersonRemove
import androidx.compose.material.icons.rounded.QrCode
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.ui.trEn
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.graphics.vector.ImageVector
import org.shadow.app.bridge.UiContact
import org.shadow.app.bridge.UiConversation
import org.shadow.app.bridge.UiConversationMedia
import org.shadow.app.bridge.UiGroupMetadata
import org.shadow.app.bridge.UiInviteBundle
import org.shadow.app.bridge.UiMessage
import org.shadow.app.ui.components.QrProfileCardDialog
import org.shadow.app.ui.components.ShadowAvatar
import org.shadow.app.ui.components.formatReadableBytes
import org.shadow.app.ui.components.springPressScale
import org.shadow.app.ui.theme.LocalShadowColors

/**
 * Complete Contact Info / Group Info Screen (`Kişi Bilgisi` / `Grup Bilgisi`).
 * Includes Shared Media / Files / Starred gallery, Disappearing timer, Simple Security Verification,
 * Favorite & Local Nickname/Notes, and Group Invite QR + Member Management.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatInfoScreen(
    conversation: UiConversation,
    contact: UiContact?,
    groupMeta: UiGroupMetadata?,
    sharedMedia: List<UiConversationMedia>,
    starredInConv: List<UiMessage>,
    pendingSmpQuestion: String? = null,
    onBack: () -> Unit,
    onStartVoiceCall: () -> Unit,
    onToggleMute: () -> Unit,
    onToggleFavorite: (Boolean) -> Unit,
    onUpdateNicknameAndNotes: (nickname: String, notes: String) -> Unit,
    onSetDisappearingSecs: (Long?) -> Unit,
    onSetEphemeralRamOnly: (Boolean) -> Unit = {},
    onProvisionOtpPad: (padBytesB64: String, padIdHex: String) -> Unit = { _, _ -> },
    onClearOtpPad: () -> Unit = {},
    onStartFriendlyVerification: (question: String, answer: String) -> Unit,
    onRespondFriendlyVerification: (answer: String) -> Unit = {},
    onUpdateGroupInfo: (title: String, description: String) -> Unit = { _, _ -> },
    onCreateGroupJoinBundle: suspend (reuseExisting: Boolean) -> UiInviteBundle?,
    onRemoveGroupMember: (leafIndex: Int) -> Unit,
    onBanGroupMember: (leafIndex: Int) -> Unit = {},
    onUnbanGroupMember: (verifyingKeyHex: String) -> Unit = {},
    onRevokeGroupJoinLink: (tokenIdHex: String) -> Unit = {},
    onToggleGroupAdmin: (leafIndex: Int, makeAdmin: Boolean) -> Unit,
    onLeaveGroup: () -> Unit = {},
    onDeleteContact: () -> Unit = {},
    onDeleteConversation: () -> Unit = {},
    onBlockContact: (Boolean) -> Unit,
    onClearHistory: () -> Unit,
) {
    val ext = LocalShadowColors.current
    var galleryTab by remember { mutableIntStateOf(0) } // 0 = Medya, 1 = Dosyalar, 2 = Yıldızlı
    var showVerifyDialog by remember { mutableStateOf(false) }
    var showEditAliasDialog by remember { mutableStateOf(false) }
    var showEditGroupDialog by remember { mutableStateOf(false) }
    var smpReplyInput by remember { mutableStateOf("") }
    var groupInviteBundle by remember { mutableStateOf<UiInviteBundle?>(null) }
    var previewMediaItem by remember { mutableStateOf<UiConversationMedia?>(null) }
    var previewMediaBitmap by remember { mutableStateOf<Bitmap?>(null) }
    var confirmAction by remember { mutableStateOf<String?>(null) } // "clear" | "leave" | "delete_contact" | "delete_conv"
    var ephemeralRamOnly by remember(conversation.idHex, conversation.ephemeralRamOnly) {
        mutableStateOf(conversation.ephemeralRamOnly)
    }
    var otpPadB64Input by remember { mutableStateOf("") }
    var otpPadIdHexInput by remember { mutableStateOf("") }
    var otpStatusText by remember { mutableStateOf<String?>(null) }
    var manualUnbanVkHex by remember { mutableStateOf("") }
    var manualRevokeTokenHex by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    val context = androidx.compose.ui.platform.LocalContext.current

    fun openGroupInviteQr(reuseExisting: Boolean) {
        scope.launch {
            val bundle = onCreateGroupJoinBundle(reuseExisting)
            if (bundle != null) {
                groupInviteBundle = bundle
            } else {
                android.widget.Toast.makeText(
                    context,
                    trEnNow("Grup daveti oluşturulamadı (yalnızca yöneticiler davet üretebilir).", "Could not create group invite (admins/owners only)."),
                    android.widget.Toast.LENGTH_LONG,
                ).show()
            }
        }
    }

    LaunchedEffect(previewMediaItem) {
        previewMediaBitmap = null
        val item = previewMediaItem
        if (item != null && item.kind == "image") {
            previewMediaBitmap = withContext(ShadowDispatchers.CryptoIo) {
                val rawBytes = ShadowCoreBridge.downloadAttachmentByMessageIdBytes(conversation.idHex, item.messageIdHex)
                    ?: item.manifestJson.takeIf { it.isNotBlank() }?.let { ShadowCoreBridge.downloadAttachmentBytes(it) }
                rawBytes?.let { bytes ->
                    // FAIL-CLOSED ISOLATED CDR (FAZ 4): NEVER decode untrusted bytes in Skia directly!
                    val clean = org.shadow.app.service.IsolatedCdrService.sanitizeInIsolatedSandbox(
                        context,
                        bytes,
                        item.filename.ifBlank { "media.png" }
                    )
                    bytes.fill(0)
                    clean?.let { safe ->
                        val bmp = runCatching { BitmapFactory.decodeByteArray(safe, 0, safe.size) }.getOrNull()
                        safe.fill(0)
                        bmp
                    }
                }
            }
        }
    }

    val imagesOnly = remember(sharedMedia) { sharedMedia.filter { it.kind == "image" } }
    val filesOnly = remember(sharedMedia) { sharedMedia.filter { it.kind != "image" } }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = trEnNow("Geri", "Back"))
                    }
                },
                title = {
                    Text(
                        text = if (conversation.isGroup) trEnNow("Grup Bilgisi", "Group Info") else trEnNow("Kişi Bilgisi", "Contact Info"),
                        fontWeight = FontWeight.Bold,
                    )
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(innerPadding)
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // Hero Header
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ShadowAvatar(
                    name = conversation.title,
                    size = 92.dp,
                    isSavedMessages = conversation.isSavedMessages,
                    isGroup = conversation.isGroup,
                    isVerified = contact != null && contact.verification != "Unverified",
                )
                Text(
                    text = if (conversation.isSavedMessages) trEnNow("Kayıtlı Mesajlar", "Saved Messages") else conversation.title,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                )
                val bioOrDesc = when {
                    conversation.isGroup -> groupMeta?.description?.ifBlank { trEnNow("${groupMeta.members.size} üye", "${groupMeta.members.size} members") } ?: trEnNow("Grup sohbeti", "Group chat")
                    contact != null -> contact.bio.ifBlank { trEnNow("Müsait", "Available") }
                    else -> trEnNow("Kişisel şifreli notlarınız", "Your private encrypted notes")
                }
                Text(
                    text = bioOrDesc,
                    style = MaterialTheme.typography.bodyMedium,
                    color = ext.mutedText,
                    textAlign = TextAlign.Center,
                )
            }

            // 4 Quick Action Buttons
            if (!conversation.isSavedMessages) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                ) {
                    if (!conversation.isGroup) {
                        InfoQuickAction(Icons.Rounded.Call, trEnNow("Sesli Ara", "Voice Call"), onStartVoiceCall)
                    }
                    InfoQuickAction(
                        icon = if (conversation.muted) Icons.AutoMirrored.Rounded.VolumeUp else Icons.Rounded.NotificationsOff,
                        label = if (conversation.muted) trEnNow("Sesi Aç", "Unmute") else trEnNow("Sessize Al", "Mute"),
                        onClick = onToggleMute,
                    )
                    if (contact != null) {
                        InfoQuickAction(
                            icon = if (contact.favorite) Icons.Rounded.Favorite else Icons.Rounded.FavoriteBorder,
                            label = if (contact.favorite) trEnNow("Favoride", "Favorited") else trEnNow("Favori", "Favorite"),
                            onClick = { onToggleFavorite(!contact.favorite) },
                        )
                        InfoQuickAction(
                            icon = Icons.Rounded.VerifiedUser,
                            label = trEnNow("Doğrula", "Verify"),
                            onClick = { showVerifyDialog = true },
                        )
                    } else if (conversation.isGroup) {
                        InfoQuickAction(
                            icon = Icons.Rounded.QrCode,
                            label = trEnNow("Davet QR", "Invite QR"),
                            onClick = { openGroupInviteQr(reuseExisting = true) },
                        )
                    }
                }
            }

            // Incoming Friendly Verification Question Banner (when peer initiated SMP!)
            if (contact != null && !pendingSmpQuestion.isNullOrBlank()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(trEnNow("Güvenlik Doğrulama Sorusu Geldi", "Security Verification Question Received"), fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
                        Text("${trEnNow("Soru", "Question")}: $pendingSmpQuestion", style = MaterialTheme.typography.bodyMedium)
                        OutlinedTextField(
                            value = smpReplyInput,
                            onValueChange = { smpReplyInput = it },
                            label = { Text(trEnNow("Ortak cevabınız", "Your shared answer")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            onClick = {
                                if (smpReplyInput.isNotBlank()) {
                                    onRespondFriendlyVerification(smpReplyInput.trim())
                                    smpReplyInput = ""
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("Cevapla ve Doğrula", "Answer & Verify")) }
                    }
                }
            }

            // Local Nickname & Private Notes Card (Contacts)
            if (contact != null) {
                var cryptoActionStatus by remember(contact.idHex) { mutableStateOf<String?>(null) }
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = if (contact.quadHybridMcElieceVerified) {
                                trEnNow("🛡️ 4-Aile PQ Doğrulandı (Classic McEliece 6688128f)", "🛡️ 4-Family PQ Verified (Classic McEliece 6688128f)")
                            } else {
                                trEnNow("🛡️ 3-Aile Quad-PQXDH Aktif (McEliece Yükseltmeye Hazır)", "🛡️ 3-Family Quad-PQXDH Active (McEliece Upgrade Ready)")
                            },
                            fontWeight = FontWeight.SemiBold,
                            color = if (contact.quadHybridMcElieceVerified) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            if (!contact.quadHybridMcElieceVerified) {
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            cryptoActionStatus = trEnNow("Classic McEliece 6688128f anahtarı üretilip gönderiliyor...", "Generating & sending Classic McEliece 6688128f key...")
                                            val r = withContext(ShadowDispatchers.NetworkSyncIo) {
                                                ShadowCoreBridge.initiateContactMcElieceUpgrade(contact.idHex)
                                            }
                                            val chunks = r.optJSONObject("data")?.optInt("chunks_sent", 0) ?: 0
                                            cryptoActionStatus = if (r.optString("status") == "ok") {
                                                trEnNow("✓ Classic McEliece 6688128f yükseltmesi başlatıldı ($chunks hücre gönderildi).", "✓ Classic McEliece 6688128f upgrade initiated ($chunks chunks sent).")
                                            } else {
                                                r.optString("message", "McEliece upgrade failed")
                                            }
                                        }
                                    },
                                    modifier = Modifier.weight(1f),
                                ) { Text(trEnNow("McEliece Yükselt", "Upgrade McEliece"), fontSize = 12.sp) }
                            }
                            OutlinedButton(
                                onClick = {
                                    scope.launch {
                                        val r = withContext(ShadowDispatchers.NetworkSyncIo) {
                                            ShadowCoreBridge.requestSessionResync(contact.idHex)
                                        }
                                        cryptoActionStatus = if (r.optString("status") == "ok") {
                                            trEnNow("✓ Oturum yenileme (Ratchet Resync) teklifi gönderildi — geçmiş korunur.", "✓ Ratchet Resync offer sent — chat history preserved.")
                                        } else {
                                            r.optString("message", "Resync failed")
                                        }
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Oturumu Yenile", "Resync Session"), fontSize = 12.sp) }
                        }
                        cryptoActionStatus?.let { msg ->
                            Text(msg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    ListItem(
                        headlineContent = { Text(trEnNow("Yerel Takma Ad ve Notlar", "Local Nickname & Notes"), fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Text(
                                contact.localNotes.ifBlank { trEnNow("Sadece sizin cihazınızda saklanan özel not ekleyin", "Add a private note stored only on your device") },
                                color = ext.mutedText,
                            )
                        },
                        trailingContent = {
                            TextButton(onClick = { showEditAliasDialog = true }) { Text(trEnNow("Düzenle", "Edit")) }
                        },
                    )
                }
            }

            // Disappearing Messages Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.Timer, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Text(trEnNow("Kaybolan Mesajlar", "Disappearing Messages"), fontWeight = FontWeight.SemiBold)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(
                            null to trEnNow("Kapalı", "Off"),
                            86_400L to trEnNow("24s", "24h"),
                            604_800L to trEnNow("7g", "7d"),
                            7_776_000L to trEnNow("90g", "90d"),
                        ).forEach { (secs, label) ->
                            FilterChip(
                                selected = conversation.disappearingSecs == secs,
                                onClick = {
                                    ShadowDebugTrace.ui("ChatInfoScreen", "disappearing_timer", "secs=$secs")
                                    onSetDisappearingSecs(secs)
                                },
                                label = { Text(label) },
                            )
                        }
                    }
                    HorizontalDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(trEnNow("Sadece RAM (Disksiz) Sohbet", "RAM-Only Ephemeral Chat"), fontWeight = FontWeight.Medium)
                            Text(
                                trEnNow("Mesajlar yalnızca geçici bellekte tutulur, kasa kilidinde sıfırlanır", "Messages stay in volatile RAM only and vanish on lock"),
                                style = MaterialTheme.typography.bodySmall,
                                color = ext.mutedText,
                            )
                        }
                        Switch(
                            checked = ephemeralRamOnly,
                            onCheckedChange = { next ->
                                ephemeralRamOnly = next
                                ShadowDebugTrace.ui("ChatInfoScreen", "ephemeral_ram_only", "enabled=$next")
                                onSetEphemeralRamOnly(next)
                            }
                        )
                    }
                }
            }

            // Shannon One-Time Pad Provisioning Card (DM Contacts)
            if (contact != null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(trEnNow("Shannon Tek-Kullanımlık Pad (OTP) Kalkanı", "Shannon One-Time Pad (OTP) Shield"), fontWeight = FontWeight.SemiBold)
                        Text(
                            trEnNow(
                                "Çift yönlü bilgi-teorik gizlilik için aynı Pad ID ve baytları HER İKİ cihaza (çevrimdışı) bağlayın.",
                                "Attach the identical Pad ID & bytes on BOTH devices (out-of-band) for bidirectional information-theoretic secrecy."
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(
                                onClick = {
                                    val rng = java.security.SecureRandom()
                                    val padBytes = ByteArray(1024).also { rng.nextBytes(it) }
                                    val idBytes = ByteArray(16).also { rng.nextBytes(it) }
                                    otpPadB64Input = android.util.Base64.encodeToString(padBytes, android.util.Base64.NO_WRAP)
                                    otpPadIdHexInput = idBytes.joinToString("") { "%02x".format(it) }
                                    padBytes.fill(0)
                                    ShadowDebugTrace.ui("ChatInfoScreen", "otp_generate_pad", "bytes=1024")
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("1 KB Pad Üret", "Gen 1 KB Pad"), fontSize = 11.sp) }
                            OutlinedButton(
                                enabled = otpPadB64Input.isNotBlank() && otpPadIdHexInput.trim().length == 32,
                                onClick = {
                                    org.shadow.app.security.ClipboardGuard.copySensitive(
                                        context,
                                        "OTP Pad",
                                        "${otpPadIdHexInput.trim()}|${otpPadB64Input.trim()}"
                                    )
                                    otpStatusText = trEnNow("Pad çifti panoya kopyalandı (eşinize çevrimdışı aktarın).", "Pad pair copied (share with peer out-of-band).")
                                    ShadowDebugTrace.ui("ChatInfoScreen", "otp_copy_pad_pair")
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Pad Kopyala", "Copy Pad"), fontSize = 11.sp) }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Button(
                                enabled = otpPadB64Input.isNotBlank() && otpPadIdHexInput.trim().length == 32,
                                onClick = {
                                    val b64 = otpPadB64Input.trim()
                                    val pid = otpPadIdHexInput.trim()
                                    otpPadB64Input = ""
                                    otpPadIdHexInput = ""
                                    ShadowDebugTrace.ui("ChatInfoScreen", "otp_provision_pad")
                                    onProvisionOtpPad(b64, pid)
                                    otpStatusText = trEnNow("✓ Shannon OTP pad kişiye bağlandı!", "✓ Shannon OTP pad provisioned for contact!")
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Pad Bağla", "Attach Pad"), fontSize = 12.sp) }
                            OutlinedButton(
                                onClick = {
                                    otpPadB64Input = ""
                                    otpPadIdHexInput = ""
                                    ShadowDebugTrace.ui("ChatInfoScreen", "otp_clear_pad")
                                    onClearOtpPad()
                                    otpStatusText = trEnNow("OTP pad temizlendi (yalnızca PQ-Ratchet + 3x-AEAD aktif).", "OTP pad cleared (PQ-Ratchet + 3x-AEAD active).")
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("OTP Temizle", "Clear OTP"), fontSize = 12.sp) }
                        }
                        OutlinedTextField(
                            value = otpPadIdHexInput,
                            onValueChange = { raw ->
                                val parts = raw.trim().split("|", limit = 2)
                                if (parts.size == 2 && parts[0].length == 32) {
                                    otpPadIdHexInput = parts[0]
                                    otpPadB64Input = parts[1]
                                } else {
                                    otpPadIdHexInput = raw
                                }
                            },
                            label = { Text(trEnNow("Pad ID (32-hex) veya id|base64", "Pad ID (32-hex) or id|base64")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = otpPadB64Input,
                            onValueChange = { raw ->
                                val parts = raw.trim().split("|", limit = 2)
                                if (parts.size == 2 && parts[0].length == 32) {
                                    otpPadIdHexInput = parts[0]
                                    otpPadB64Input = parts[1]
                                } else {
                                    otpPadB64Input = raw
                                }
                            },
                            label = { Text(trEnNow("OTP Pad Baytları (Base64)", "OTP Pad Bytes (Base64)")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        otpStatusText?.let {
                            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }

            // Shared Media · Files · Starred Tabbed Gallery
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    TabRow(selectedTabIndex = galleryTab) {
                        Tab(selected = galleryTab == 0, onClick = { galleryTab = 0 }, text = { Text(trEnNow("Medya (${imagesOnly.size})", "Media (${imagesOnly.size})")) })
                        Tab(selected = galleryTab == 1, onClick = { galleryTab = 1 }, text = { Text(trEnNow("Dosyalar (${filesOnly.size})", "Files (${filesOnly.size})")) })
                        Tab(selected = galleryTab == 2, onClick = { galleryTab = 2 }, text = { Text(trEnNow("Yıldızlı (${starredInConv.size})", "Starred (${starredInConv.size})")) })
                    }
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        when (galleryTab) {
                            0 -> if (imagesOnly.isEmpty()) {
                                Text(trEn("Paylaşılan fotoğraf yok", "No shared photos"), color = ext.mutedText, style = MaterialTheme.typography.bodySmall)
                            } else {
                                imagesOnly.take(16).forEach { item ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { previewMediaItem = item }
                                            .padding(vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    ) {
                                        Icon(Icons.Rounded.Image, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                        Text(item.filename, modifier = Modifier.weight(1f), fontWeight = FontWeight.Medium)
                                        Text(formatReadableBytes(item.sizeBytes), fontSize = 12.sp, color = ext.mutedText)
                                    }
                                }
                            }
                            1 -> if (filesOnly.isEmpty()) {
                                Text(trEn("Paylaşılan dosya yok", "No shared files"), color = ext.mutedText, style = MaterialTheme.typography.bodySmall)
                            } else {
                                filesOnly.take(16).forEach { item ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { previewMediaItem = item }
                                            .padding(vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    ) {
                                        Icon(Icons.AutoMirrored.Rounded.InsertDriveFile, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                        Text(item.filename, modifier = Modifier.weight(1f), fontWeight = FontWeight.Medium)
                                        Text(formatReadableBytes(item.sizeBytes), fontSize = 12.sp, color = ext.mutedText)
                                    }
                                }
                            }
                            else -> if (starredInConv.isEmpty()) {
                                Text(trEnNow("Bu sohbette yıldızlı mesaj yok", "No starred messages in this chat"), color = ext.mutedText, style = MaterialTheme.typography.bodySmall)
                            } else {
                                starredInConv.take(8).forEach { sm ->
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Icon(Icons.Rounded.Star, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(16.dp))
                                        Text(sm.text.ifBlank { sm.filename ?: trEnNow("Medya", "Media") }, maxLines = 1)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Group Members Management (when Group — LIVE-BUG-25 FIX: show loading card instead of blank gap!)
            if (conversation.isGroup && groupMeta == null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                        Text(trEn("Grup üyeleri yükleniyor...", "Loading group members..."), color = ext.mutedText)
                    }
                }
            }
            if (conversation.isGroup && groupMeta != null) {
                var dcnetRoundIdText by remember(groupMeta.groupIdHex) { mutableStateOf("1") }
                var dcnetAnonMsg by remember(groupMeta.groupIdHex) { mutableStateOf("") }
                var groupProtoStatus by remember(groupMeta.groupIdHex) { mutableStateOf<String?>(null) }
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            trEnNow("🛡️ Ağ Üzeri Grup DC-Net & Çoklu Yönetici", "🛡️ Over-the-Network Group DC-Net & Multi-Admin"),
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            trEnNow(
                                "3–16 üyeli gruplarda kimliği matematiksel olarak gizli anonim yayın yapın (boş bırakırsanız örtü katılımı gönderilir).",
                                "Broadcast unconditionally anonymous messages across 3–16 members (leave blank to contribute cover traffic)."
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = dcnetRoundIdText,
                                onValueChange = { dcnetRoundIdText = it.filter(Char::isDigit).take(6) },
                                label = { Text(trEnNow("Tur #", "Round #")) },
                                singleLine = true,
                                modifier = Modifier.width(96.dp),
                            )
                            OutlinedTextField(
                                value = dcnetAnonMsg,
                                onValueChange = { dcnetAnonMsg = it },
                                label = { Text(trEnNow("Anonim mesaj (opsiyonel)", "Anonymous msg (optional)")) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            Button(
                                enabled = groupMeta.members.size >= 3,
                                onClick = {
                                    val rid = dcnetRoundIdText.toLongOrNull() ?: 1L
                                    val msg = dcnetAnonMsg.trim().takeIf { it.isNotEmpty() }
                                    dcnetAnonMsg = ""
                                    scope.launch {
                                        val r = withContext(ShadowDispatchers.NetworkSyncIo) {
                                            ShadowCoreBridge.startGroupDcNetRound(groupMeta.groupIdHex, rid, msg)
                                        }
                                        val d = r.optJSONObject("data")
                                        groupProtoStatus = if (r.optString("status") == "ok" && d != null) {
                                            val subs = d.optInt("submissions_received", 0)
                                            val exp = d.optInt("expected_members", 0)
                                            val done = d.optBoolean("completed", false)
                                            if (done) {
                                                trEnNow("✓ DC-Net Tur #$rid tamamlandı ($subs/$exp)!", "✓ DC-Net Round #$rid completed ($subs/$exp)!")
                                            } else {
                                                trEnNow("✓ DC-Net Tur #$rid gönderildi ($subs/$exp üye bekleniyor).", "✓ DC-Net Round #$rid sent (waiting $subs/$exp members).")
                                            }
                                        } else {
                                            r.optString("message", "DC-Net failed")
                                        }
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("DC-Net Katıl", "Join DC-Net"), fontSize = 12.sp) }
                            OutlinedButton(
                                enabled = groupMeta.members.size >= 3,
                                onClick = {
                                    val rid = dcnetRoundIdText.toLongOrNull() ?: 1L
                                    scope.launch {
                                        val r = withContext(ShadowDispatchers.NetworkSyncIo) {
                                            ShadowCoreBridge.getGroupDcNetRoundStatus(groupMeta.groupIdHex, rid)
                                        }
                                        val d = r.optJSONObject("data")
                                        groupProtoStatus = if (r.optString("status") == "ok" && d != null) {
                                            val resv = d.optInt("reservations_received", 0)
                                            val subs = d.optInt("submissions_received", 0)
                                            val exp = d.optInt("expected_members", 0)
                                            val disr = d.optInt("disruptors_detected", 0)
                                            val done = d.optBoolean("completed", false)
                                            val rec = d.optString("recovered_message", "").takeIf { it.isNotBlank() && it != "null" }
                                            if (done && rec != null) {
                                                trEnNow(
                                                    "✓ Tur #$rid çözüldü ($subs/$exp, bozucu=$disr): $rec",
                                                    "✓ Round #$rid decoded ($subs/$exp, disruptors=$disr): $rec"
                                                )
                                            } else if (done) {
                                                trEnNow(
                                                    "✓ Tur #$rid tamamlandı ($subs/$exp · yalnızca örtü trafiği, bozucu=$disr).",
                                                    "✓ Round #$rid complete ($subs/$exp · cover traffic only, disruptors=$disr)."
                                                )
                                            } else {
                                                trEnNow(
                                                    "Tur #$rid: rezervasyon=$resv/$exp · katılım=$subs/$exp · bozucu=$disr",
                                                    "Round #$rid: reservations=$resv/$exp · submissions=$subs/$exp · disruptors=$disr"
                                                )
                                            }
                                        } else {
                                            r.optString("message", "DC-Net status unavailable")
                                        }
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Tur Durumu", "Round Status"), fontSize = 12.sp) }
                        }
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    val r = withContext(ShadowDispatchers.NetworkSyncIo) {
                                        ShadowCoreBridge.syncGroupJoinLinksToAdmins(groupMeta.groupIdHex)
                                    }
                                    val synced = r.optJSONObject("data")?.optInt("synced_admins", 0) ?: 0
                                    groupProtoStatus = if (r.optString("status") == "ok") {
                                        trEnNow("✓ Davet anahtarları $synced yöneticiye eşitlendi (kurucu çevrimdışı kabul aktif).", "✓ Join keys synced to $synced admins (offline-creator admission active).")
                                    } else {
                                        r.optString("message", "Admin sync failed")
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("Yönetici Davet Anahtarlarını Eşitle", "Sync Admin Join Keys"), fontSize = 12.sp) }
                        groupProtoStatus?.let { st ->
                            Text(st, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(trEnNow("Grup Üyeleri (${groupMeta.members.size})", "Group Members (${groupMeta.members.size})"), fontWeight = FontWeight.Bold)
                            Row {
                                TextButton(onClick = { showEditGroupDialog = true }) { Text(trEnNow("Düzenle", "Edit")) }
                                TextButton(onClick = { openGroupInviteQr(reuseExisting = true) }) {
                                    Text(trEnNow("Davet QR", "Invite QR"))
                                }
                            }
                        }
                        HorizontalDivider()
                        groupMeta.members.forEach { member ->
                            val roleLabel = when (member.role) {
                                "Owner" -> trEnNow("Kurucu", "Owner")
                                "Admin" -> trEnNow("Yönetici", "Admin")
                                else -> trEnNow("Üye", "Member")
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                ShadowAvatar(name = member.displayName, size = 38.dp)
                                Spacer(modifier = Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(member.displayName, fontWeight = FontWeight.Medium)
                                    Text(roleLabel, fontSize = 12.sp, color = ext.mutedText)
                                }
                                if (member.role != "Owner") {
                                    TextButton(onClick = {
                                        ShadowDebugTrace.ui("ChatInfoScreen", "toggle_group_admin", "leaf=${member.leafIndex}")
                                        onToggleGroupAdmin(member.leafIndex, member.role != "Admin")
                                    }) {
                                        Text(if (member.role == "Admin") trEnNow("Üye Yap", "Make Member") else trEnNow("Yönetici Yap", "Make Admin"), fontSize = 12.sp)
                                    }
                                    IconButton(onClick = {
                                        ShadowDebugTrace.ui("ChatInfoScreen", "remove_group_member", "leaf=${member.leafIndex}")
                                        onRemoveGroupMember(member.leafIndex)
                                    }) {
                                        Icon(Icons.Rounded.PersonRemove, contentDescription = trEnNow("Çıkar", "Remove"), tint = ext.dangerRed)
                                    }
                                    IconButton(onClick = {
                                        ShadowDebugTrace.ui("ChatInfoScreen", "ban_group_member", "leaf=${member.leafIndex}")
                                        onBanGroupMember(member.leafIndex)
                                    }) {
                                        Icon(Icons.Rounded.Block, contentDescription = trEnNow("Yasakla", "Ban"), tint = ext.dangerRed)
                                    }
                                }
                            }
                        }

                        // Banned Members & Unban Controls
                        if (groupMeta.bannedVerifyingKeysHex.isNotEmpty()) {
                            HorizontalDivider()
                            Text(trEnNow("Yasaklı Üyeler (${groupMeta.bannedVerifyingKeysHex.size})", "Banned Members (${groupMeta.bannedVerifyingKeysHex.size})"), fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                            groupMeta.bannedVerifyingKeysHex.forEach { vkHex ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text("${vkHex.take(16)}…${vkHex.takeLast(8)}", fontSize = 11.sp, color = ext.mutedText)
                                    TextButton(onClick = {
                                        ShadowDebugTrace.ui("ChatInfoScreen", "unban_group_member")
                                        onUnbanGroupMember(vkHex)
                                    }) { Text(trEnNow("Yasağı Kaldır", "Unban"), fontSize = 11.sp) }
                                }
                            }
                        } else {
                            HorizontalDivider()
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = manualUnbanVkHex,
                                    onValueChange = { manualUnbanVkHex = it },
                                    label = { Text(trEnNow("Yasak Kaldır (64-hex Anahtar)", "Unban Key (64-hex)")) },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(
                                    enabled = manualUnbanVkHex.trim().length == 64,
                                    onClick = {
                                        val vk = manualUnbanVkHex.trim()
                                        manualUnbanVkHex = ""
                                        ShadowDebugTrace.ui("ChatInfoScreen", "unban_manual")
                                        onUnbanGroupMember(vk)
                                    },
                                ) { Text(trEnNow("Kaldır", "Unban")) }
                            }
                        }

                        // Active Group Join Links & Revocation
                        val activeLinks = groupMeta.joinLinks.filter { !it.revoked }
                        HorizontalDivider()
                        Text(trEnNow("Aktif Davet Bağlantıları (${activeLinks.size})", "Active Invite Links (${activeLinks.size})"), fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                        activeLinks.forEach { link ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    "${link.tokenIdHex.take(12)}… (${link.currentUses}/${link.maxUses})",
                                    fontSize = 11.sp,
                                    color = ext.mutedText,
                                )
                                TextButton(onClick = {
                                    ShadowDebugTrace.ui("ChatInfoScreen", "revoke_group_join_link")
                                    onRevokeGroupJoinLink(link.tokenIdHex)
                                }) { Text(trEnNow("İptal Et", "Revoke"), color = ext.dangerRed, fontSize = 11.sp) }
                            }
                        }
                        if (activeLinks.isEmpty()) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = manualRevokeTokenHex,
                                    onValueChange = { manualRevokeTokenHex = it },
                                    label = { Text(trEnNow("Davet Token İptal (32-hex)", "Revoke Token (32-hex)")) },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(
                                    enabled = manualRevokeTokenHex.trim().length == 32,
                                    onClick = {
                                        val tid = manualRevokeTokenHex.trim()
                                        manualRevokeTokenHex = ""
                                        ShadowDebugTrace.ui("ChatInfoScreen", "revoke_group_join_link_manual")
                                        onRevokeGroupJoinLink(tid)
                                    },
                                ) { Text(trEnNow("İptal", "Revoke")) }
                            }
                        }
                    }
                }
            }

            // Destructive Actions (THT-26 FIX: EVERY destructive action requires confirmation!)
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column {
                    ListItem(
                        headlineContent = { Text(trEn("Sohbet Geçmişini Temizle", "Clear Chat History"), color = ext.dangerRed) },
                        leadingContent = { Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = ext.dangerRed) },
                        modifier = Modifier.clickable { confirmAction = "clear" },
                    )
                    if (conversation.isGroup) {
                        HorizontalDivider()
                        ListItem(
                            headlineContent = { Text(trEn("Gruptan Ayrıl", "Leave Group"), color = ext.dangerRed, fontWeight = FontWeight.SemiBold) },
                            supportingContent = { Text(trEn("Grup anahtarları döndürülür ve bu sohbet cihazdan silinir", "Group keys rotate and this chat is removed from your device")) },
                            leadingContent = { Icon(Icons.Rounded.PersonRemove, contentDescription = null, tint = ext.dangerRed) },
                            modifier = Modifier.clickable { confirmAction = "leave" },
                        )
                    }
                    if (contact != null) {
                        HorizontalDivider()
                        ListItem(
                            headlineContent = {
                                Text(
                                    text = if (contact.blocked) trEn("Engeli Kaldır", "Unblock Contact") else trEn("Kişiyi Engelle", "Block Contact"),
                                    color = ext.dangerRed,
                                )
                            },
                            leadingContent = { Icon(Icons.Rounded.Block, contentDescription = null, tint = ext.dangerRed) },
                            modifier = Modifier.clickable { onBlockContact(!contact.blocked) },
                        )
                        HorizontalDivider()
                        ListItem(
                            headlineContent = { Text(trEn("Kişiyi ve Sohbeti Kalıcı Sil", "Permanently Delete Contact & Chat"), color = ext.dangerRed, fontWeight = FontWeight.SemiBold) },
                            leadingContent = { Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = ext.dangerRed) },
                            modifier = Modifier.clickable { confirmAction = "delete_contact" },
                        )
                    } else if (!conversation.isSavedMessages && !conversation.isGroup) {
                        HorizontalDivider()
                        ListItem(
                            headlineContent = { Text(trEn("Sohbeti Sil", "Delete Conversation"), color = ext.dangerRed) },
                            leadingContent = { Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = ext.dangerRed) },
                            modifier = Modifier.clickable { confirmAction = "delete_conv" },
                        )
                    }
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }

    // Simple Security Verification Dialog (Zero cryptographic jargon!)
    if (showVerifyDialog && contact != null) {
        var question by remember { mutableStateOf("") }
        var answer by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showVerifyDialog = false },
            title = { Text(trEnNow("Kişi Güvenlik Doğrulaması", "Contact Security Verification"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = trEnNow("Bu sohbet uçtan uca gizlidir. Karşı tarafın gerçekten doğru kişi olduğunu teyit etmek için şu 4 sembolü yüz yüze karşılaştırabilir veya yalnızca ikinizin bildiği bir soru sorabilirsiniz:", "This chat is end-to-end encrypted. Compare these 4 symbols in person or ask a zero-knowledge question only the two of you know:"),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = contact.sasFingerprint.ifBlank { "🛡️ 🔑 🧭 🦉" },
                            textAlign = TextAlign.Center,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                    OutlinedTextField(
                        value = question,
                        onValueChange = { question = it },
                        label = { Text(trEnNow("Ortak Soru (Örn. İlk tanıştığımız kafe?)", "Shared Question (e.g., Where did we first meet?)")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = answer,
                        onValueChange = { answer = it },
                        label = { Text(trEnNow("Gizli Cevap (Ağda paylaşılmaz)", "Secret Answer (never sent over the network)")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        if (question.isNotBlank() && answer.isNotBlank()) {
                            onStartFriendlyVerification(question.trim(), answer.trim())
                            showVerifyDialog = false
                        }
                    },
                ) { Text(trEnNow("Doğrulama Gönder", "Send Verification")) }
            },
            dismissButton = {
                TextButton(onClick = { showVerifyDialog = false }) { Text(trEnNow("Kapat", "Close")) }
            },
        )
    }

    // Edit Local Alias & Notes Dialog
    if (showEditAliasDialog && contact != null) {
        var nick by remember { mutableStateOf(contact.displayName) }
        var notes by remember { mutableStateOf(contact.localNotes) }
        AlertDialog(
            onDismissRequest = { showEditAliasDialog = false },
            title = { Text(trEnNow("Kişiyi Düzenle", "Edit Contact"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = nick,
                        onValueChange = { nick = it },
                        label = { Text(trEnNow("Görünen Takma Ad", "Display Alias")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = notes,
                        onValueChange = { notes = it },
                        label = { Text(trEnNow("Özel Notunuz", "Private Note")) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    onUpdateNicknameAndNotes(nick.trim(), notes.trim())
                    showEditAliasDialog = false
                }) { Text(trEnNow("Kaydet", "Save")) }
            },
            dismissButton = {
                TextButton(onClick = { showEditAliasDialog = false }) { Text(trEnNow("İptal", "Cancel")) }
            },
        )
    }

    // Edit Group Title & Description Dialog
    if (showEditGroupDialog && groupMeta != null) {
        var gTitle by remember { mutableStateOf(groupMeta.title) }
        var gDesc by remember { mutableStateOf(groupMeta.description) }
        AlertDialog(
            onDismissRequest = { showEditGroupDialog = false },
            title = { Text(trEnNow("Grup Bilgilerini Düzenle", "Edit Group Info"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = gTitle,
                        onValueChange = { gTitle = it },
                        label = { Text(trEnNow("Grup Adı", "Group Name")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = gDesc,
                        onValueChange = { gDesc = it },
                        label = { Text(trEnNow("Grup Açıklaması", "Group Description")) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    if (gTitle.trim().isNotEmpty()) {
                        onUpdateGroupInfo(gTitle.trim(), gDesc.trim())
                        showEditGroupDialog = false
                    }
                }) { Text(trEnNow("Kaydet", "Save")) }
            },
            dismissButton = {
                TextButton(onClick = { showEditGroupDialog = false }) { Text(trEnNow("İptal", "Cancel")) }
            },
        )
    }

    // PRT-12 FIX: Clickable Shared Media Preview Dialog
    previewMediaItem?.let { item ->
        AlertDialog(
            onDismissRequest = { previewMediaItem = null },
            title = { Text(item.filename, fontWeight = FontWeight.Bold) },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    val bmp = previewMediaBitmap
                    if (bmp != null && !bmp.isRecycled) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = item.filename,
                            contentScale = ContentScale.Fit,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(220.dp),
                        )
                    } else {
                        Text("${item.senderName} · ${formatReadableBytes(item.sizeBytes)}")
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { previewMediaItem = null }) { Text(trEn("Kapat", "Close")) }
            },
        )
    }

    // THT-26 FIX: Confirmation Dialog for Destructive Actions
    confirmAction?.let { act ->
        val (title, body) = when (act) {
            "clear" -> trEn("Sohbeti Temizle?", "Clear Chat History?") to trEn("Tüm yerel mesajlar silinecektir.", "All local messages will be deleted.")
            "leave" -> trEn("Gruptan Ayrıl?", "Leave Group?") to trEn("RFC 9420 ayrılma teklifi gönderilecek ve yerel grup anahtarlarınız sıfırlanacaktır.", "An RFC 9420 leave proposal will be emitted and your local keys wiped.")
            "delete_contact" -> trEn("Kişiyi Kalıcı Sil?", "Delete Contact?") to trEn("Kişi ve tüm sohbet geçmişi silinecektir.", "The contact and full chat history will be removed.")
            else -> trEn("Sohbeti Sil?", "Delete Conversation?") to trEn("Bu sohbet cihazdan silinecektir.", "This conversation will be removed from your device.")
        }
        AlertDialog(
            onDismissRequest = { confirmAction = null },
            title = { Text(title, fontWeight = FontWeight.Bold) },
            text = { Text(body) },
            confirmButton = {
                Button(onClick = {
                    val pending = confirmAction
                    confirmAction = null
                    when (pending) {
                        "clear" -> onClearHistory()
                        "leave" -> onLeaveGroup()
                        "delete_contact" -> onDeleteContact()
                        "delete_conv" -> onDeleteConversation()
                    }
                }) { Text(trEn("Onayla", "Confirm")) }
            },
            dismissButton = {
                TextButton(onClick = { confirmAction = null }) { Text(trEn("İptal", "Cancel")) }
            },
        )
    }

    // Group Invite Visual QR Card (SINGLE STATIC PQ-QR!)
    groupInviteBundle?.let { bundle ->
        QrProfileCardDialog(
            title = trEnNow("${conversation.title} · Davet Kartı", "${conversation.title} · Invite Card"),
            subtitle = trEnNow("Katılmasını istediğiniz kişilere bu sabit QR kodu okutun veya kısa bağlantıyı paylaşın.", "Have people scan this static QR code or share the short invite link to join."),
            payloadUri = bundle.uri,
            offlineCardUri = bundle.offlineUri,
            ownerName = conversation.title,
            onRegenerate = { openGroupInviteQr(reuseExisting = false) },
            onDismiss = { groupInviteBundle = null },
        )
    }
}

@Composable
private fun InfoQuickAction(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
) {
    val src = remember { MutableInteractionSource() }
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
        modifier = Modifier
            .springPressScale(src, 0.92f)
            .clickable(interactionSource = src, indication = null, onClick = onClick),
    ) {
        Surface(
            shape = CircleShape,
            color = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier.size(50.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(icon, contentDescription = label, tint = MaterialTheme.colorScheme.primary)
            }
        }
        Text(label, fontSize = 12.sp, fontWeight = FontWeight.Medium)
    }
}
