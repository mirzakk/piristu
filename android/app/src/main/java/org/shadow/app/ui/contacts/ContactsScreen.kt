package org.shadow.app.ui.contacts

import org.shadow.app.ui.trEnNow

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.nfc.NfcAdapter
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.ChatBubbleOutline
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.PeopleOutline
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.QrCode
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiContact
import org.shadow.app.bridge.UiInviteBundle
import org.shadow.app.bridge.UiInvitePreview
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.hardware.ShadowHcePairingService
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.components.EmptyStateView
import org.shadow.app.ui.components.QrCodeScannerOverlay
import org.shadow.app.ui.components.QrProfileCardDialog
import org.shadow.app.ui.components.ShadowAvatar
import org.shadow.app.ui.theme.LocalShadowColors

/**
 * Friendly WhatsApp / Signal Contacts Tab (`Kişiler`) with Favorites strip,
 * Alphabetical directory, Visual QR Invite Card, 1-Tap Clipboard Detect, and NFC Pairing.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ContactsScreen(
    contacts: List<UiContact>,
    selfDisplayName: String = "",
    generatedInviteBundle: UiInviteBundle?,
    pendingCompactInviteCount: Int = 0,
    onEnsureInvite: (forceNew: Boolean) -> Unit,
    onAcceptInvite: (uri: String, nickname: String, qrVerified: Boolean) -> Unit,
    onOpenChatWithContact: (UiContact) -> Unit,
    onOpenContactInfo: (UiContact) -> Unit,
    onStartVoiceCall: (String) -> Unit,
    openAddSheetInitially: Boolean = false,
    onConsumeAddSheetTrigger: () -> Unit = {},
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ext = LocalShadowColors.current
    var searchQuery by remember { mutableStateOf("") }
    var showAddSheet by remember { mutableStateOf(false) }
    var showMyQrCard by remember { mutableStateOf(false) }
    var showQrScanner by remember { mutableStateOf(false) }
    var showAcceptDialog by remember { mutableStateOf(false) }
    var incomingUri by remember { mutableStateOf("") }
    var nicknameInput by remember { mutableStateOf("") }
    var invitePreview by remember { mutableStateOf<UiInvitePreview?>(null) }
    var inviteValidationError by remember { mutableStateOf<String?>(null) }
    var nfcInfoVisible by remember { mutableStateOf(false) }

    LaunchedEffect(incomingUri, showAcceptDialog) {
        if (!showAcceptDialog || incomingUri.isBlank()) {
            invitePreview = null
            inviteValidationError = null
            return@LaunchedEffect
        }
        // Debounce keystrokes/chunked input so typing a 286-char URI doesn't spam JNI!
        delay(180L)
        val extracted = SecureMediaAndNfcManager.extractPairingUri(incomingUri)
        if (extracted == null || extracted.length < 24) {
            invitePreview = null
            inviteValidationError = trEnNow(
                "Geçerli bir Piristu davet bağlantısı bulunamadı (piristu://i/... bekleniyor).",
                "No valid Piristu invite link detected (expected piristu://i/...)."
            )
            return@LaunchedEffect
        }
        val preview = withContext(ShadowDispatchers.CryptoIo) {
            ShadowCoreBridge.inspectInviteUri(extracted)
        }
        if (preview == null) {
            invitePreview = null
            inviteValidationError = trEnNow(
                "Davet bağlantısı bozuk, eksik veya imzası geçersiz.",
                "Invite link is truncated, corrupted, or has an invalid signature."
            )
        } else if (preview.isSelf) {
            invitePreview = preview
            inviteValidationError = trEnNow(
                "Kendi davet bağlantınızı kendinize ekleyemezsiniz.",
                "You cannot add your own invite link."
            )
        } else if (preview.isExpired) {
            invitePreview = preview
            inviteValidationError = trEnNow(
                "Bu davet bağlantısının süresi dolmuş. Yeni bir davet isteyin.",
                "This invite link has expired. Ask your contact for a fresh invite."
            )
        } else {
            invitePreview = preview
            inviteValidationError = null
        }
    }

    val inviteCardPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { fileUri ->
        VaultSessionManager.markSystemPickerFinished()
        if (fileUri != null) {
            scope.launch {
                val txt = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(fileUri)?.use { stream ->
                            val out = ByteArrayOutputStream()
                            val buf = ByteArray(8_192)
                            var total = 0
                            while (true) {
                                val n = stream.read(buf)
                                if (n <= 0) break
                                total += n
                                if (total > 1024 * 1024) return@use null
                                out.write(buf, 0, n)
                            }
                            String(out.toByteArray(), Charsets.UTF_8).trim()
                        }
                    }.getOrNull()
                }
                if (!txt.isNullOrBlank()) {
                    incomingUri = SecureMediaAndNfcManager.extractPairingUri(txt) ?: txt
                }
            }
        }
    }

    LaunchedEffect(openAddSheetInitially) {
        if (openAddSheetInitially) {
            showAddSheet = true
            onConsumeAddSheetTrigger()
        }
    }

    if (showQrScanner) {
        QrCodeScannerOverlay(
            title = trEnNow("Piristu QR Kodunu Tara", "Scan Piristu QR Code"),
            onPasteLinkManually = {
                showQrScanner = false
                showAcceptDialog = true
            },
            onQrScanned = { rawScanned ->
                showQrScanner = false
                val extracted = SecureMediaAndNfcManager.extractPairingUri(rawScanned) ?: rawScanned.trim()
                when (SecureMediaAndNfcManager.classifyPairingUri(extracted)) {
                    SecureMediaAndNfcManager.PairingUriKind.CONTACT_COMPACT,
                    SecureMediaAndNfcManager.PairingUriKind.CONTACT_FULL,
                    SecureMediaAndNfcManager.PairingUriKind.GROUP_COMPACT,
                    SecureMediaAndNfcManager.PairingUriKind.GROUP_FULL,
                    SecureMediaAndNfcManager.PairingUriKind.AIRGAP_DROPLET -> {
                        onAcceptInvite(extracted, "", true)
                    }
                    else -> {
                        incomingUri = extracted
                        showAcceptDialog = true
                    }
                }
            },
            onDismiss = { showQrScanner = false },
        )
        return
    }

    val activeContacts = remember(contacts, searchQuery) {
        contacts
            .filter { !it.blocked }
            .filter {
                searchQuery.isBlank() ||
                    it.displayName.contains(searchQuery, ignoreCase = true) ||
                    it.bio.contains(searchQuery, ignoreCase = true)
            }
            .sortedBy { it.displayName.lowercase() }
    }
    val favorites = remember(activeContacts) { activeContacts.filter { it.favorite } }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = { Text(trEnNow("Kişiler", "Contacts"), fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = { showQrScanner = true }) {
                        Icon(Icons.Rounded.QrCodeScanner, contentDescription = trEnNow("QR Tara", "Scan QR"))
                    }
                    IconButton(onClick = {
                        onEnsureInvite(false)
                        showMyQrCard = true
                    }) {
                        Icon(Icons.Rounded.QrCode, contentDescription = trEnNow("QR Kodum", "My QR Code"))
                    }
                },
            )
        },
        floatingActionButton = {
            FloatingActionButton(
                onClick = { showAddSheet = true },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                shape = CircleShape,
            ) {
                Icon(Icons.Rounded.PersonAdd, contentDescription = trEnNow("Kişi ekle", "Add contact"))
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            if (pendingCompactInviteCount > 0) {
                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                ) {
                    Text(
                        text = trEnNow(
                            "⏳ $pendingCompactInviteCount davet anonimlik ağı üzerinden otomatik doğrulanıyor...",
                            "⏳ $pendingCompactInviteCount invite(s) automatically completing over anonymity network..."
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    )
                }
            }
            if (contacts.isNotEmpty()) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text(trEnNow("Kişi ara...", "Search contacts...")) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    singleLine = true,
                    shape = RoundedCornerShape(24.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                )
            }

            if (favorites.isNotEmpty()) {
                Text(
                    text = trEnNow("Favoriler", "Favorites"),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    favorites.forEach { fav ->
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            modifier = Modifier
                                .width(64.dp)
                                .clickable { onOpenChatWithContact(fav) },
                        ) {
                            ShadowAvatar(
                                name = fav.displayName,
                                size = 54.dp,
                                isVerified = fav.verification != "Unverified",
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = fav.displayName,
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
                HorizontalDivider(modifier = Modifier.padding(top = 6.dp))
            }

            if (activeContacts.isEmpty()) {
                EmptyStateView(
                    icon = Icons.Rounded.PeopleOutline,
                    title = trEnNow("Rehberiniz henüz boş", "No contacts yet"),
                    subtitle = trEnNow("Telefon numarası paylaşmadan, yalnızca QR kod veya davet bağlantısıyla güvenle kişi ekleyin.", "Add contacts securely with a QR code or invite link—no phone number required."),
                    actionLabel = trEnNow("Kişi Ekle", "Add Contact"),
                    onAction = { showAddSheet = true },
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(bottom = 88.dp),
                ) {
                    items(activeContacts, key = { it.idHex }) { contact ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onOpenContactInfo(contact) }
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            ShadowAvatar(
                                name = contact.displayName,
                                size = 48.dp,
                                isVerified = contact.verification != "Unverified",
                            )
                            Spacer(modifier = Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = contact.displayName,
                                    fontWeight = FontWeight.SemiBold,
                                    style = MaterialTheme.typography.bodyLarge,
                                )
                                Text(
                                    text = contact.bio.ifBlank { trEnNow("Müsait", "Available") },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(onClick = { onOpenChatWithContact(contact) }) {
                                Icon(
                                    Icons.Rounded.ChatBubbleOutline,
                                    contentDescription = trEnNow("Mesaj gönder", "Send message"),
                                    tint = MaterialTheme.colorScheme.primary,
                                )
                            }
                            IconButton(onClick = { onStartVoiceCall(contact.idHex) }) {
                                Icon(
                                    Icons.Rounded.Call,
                                    contentDescription = trEnNow("Sesli ara", "Voice call"),
                                    tint = MaterialTheme.colorScheme.primary,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    // Friendly "Add Contact" Modal Sheet (ZERO raw technical URI forms exposed upfront!)
    if (showAddSheet) {
        ModalBottomSheet(
            onDismissRequest = { showAddSheet = false },
            sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true),
        ) {
            Column(
                modifier = Modifier
                    .padding(bottom = 24.dp),
            ) {
                Text(
                    text = trEnNow("Kişi Ekle", "Add Contact"),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                ListItem(
                    headlineContent = { Text(trEnNow("QR Kodumu Göster & Paylaş", "Show & Share My QR Code"), fontWeight = FontWeight.Medium) },
                    supportingContent = { Text(trEnNow("Sabit yüksek kontrastlı QR kod veya kısa davet bağlantısı paylaşın", "Show your crisp static QR code or share a short invite link")) },
                    leadingContent = { Icon(Icons.Rounded.QrCode, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        onEnsureInvite(false)
                        showMyQrCard = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Kamera veya Galeriden QR Tara", "Scan QR from Camera or Gallery"), fontWeight = FontWeight.Medium) },
                    supportingContent = { Text(trEnNow("Arkadaşınızın ekranındaki veya galerinizdeki QR kodu tarayarak doğrulayın", "Scan your friend’s screen or a saved QR image for verified pairing")) },
                    leadingContent = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        showQrScanner = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Davet Bağlantısı ile Ekle", "Add via Invite Link"), fontWeight = FontWeight.Medium) },
                    supportingContent = { Text(trEnNow("Size gönderilen kısa piristu://i/... bağlantısını panodan tek tıkla kabul edin", "Accept a short piristu://i/... invite link from clipboard in one tap")) },
                    leadingContent = { Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        val rawClip = cm?.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
                        val extracted = SecureMediaAndNfcManager.extractPairingUri(rawClip)
                        if (extracted != null) {
                            incomingUri = extracted
                        }
                        showAcceptDialog = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("NFC ile Dokundurarak Eşleş", "Tap-to-Pair via NFC"), fontWeight = FontWeight.Medium) },
                    supportingContent = { Text(trEnNow("İki telefonu arka arkaya yaklaştırın (~265 B anlık HCE eşleşme)", "Hold two phones back-to-back (~265 B instant HCE pairing)")) },
                    leadingContent = { Icon(Icons.Rounded.Nfc, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        onEnsureInvite(false)
                        nfcInfoVisible = true
                    },
                )
            }
        }
    }

    if (showMyQrCard) {
        QrProfileCardDialog(
            title = trEnNow("Kişisel Davet Kartım", "My Personal Invite Card"),
            subtitle = trEnNow("Bu sabit QR kodu arkadaşınıza okutun veya kısa bağlantıyı paylaşın.", "Let your friend scan this static QR code or share the short invite link."),
            payloadUri = generatedInviteBundle?.uri ?: "",
            offlineCardUri = generatedInviteBundle?.offlineUri,
            ownerName = selfDisplayName.ifBlank { generatedInviteBundle?.displayName },
            onScanCode = {
                showMyQrCard = false
                showQrScanner = true
            },
            onRegenerate = { onEnsureInvite(true) },
            onDismiss = { showMyQrCard = false },
        )
    }

    if (showAcceptDialog) {
        val canSubmit = incomingUri.isNotBlank() && inviteValidationError == null && invitePreview != null
        AlertDialog(
            onDismissRequest = { showAcceptDialog = false },
            title = { Text(trEnNow("Davet Bağlantısı Kabul Et", "Accept Invite Link"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (invitePreview?.kind != "group") {
                        OutlinedTextField(
                            value = nicknameInput,
                            onValueChange = { nicknameInput = it },
                            label = { Text(trEnNow("Kişi Adı (İsteğe bağlı)", "Contact Name (Optional)")) },
                            placeholder = { Text(invitePreview?.displayName?.ifBlank { trEnNow("Örn. Ahmet", "e.g., Alex") } ?: trEnNow("Örn. Ahmet", "e.g., Alex")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    if (incomingUri.length > 512) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = trEnNow("✓ Çevrimdışı PQ Davet Kartı (${(incomingUri.length + 512) / 1024} KB)", "✓ Offline PQ Invite Card (${(incomingUri.length + 512) / 1024} KB)"),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = { incomingUri = "" }) {
                                    Text(trEnNow("Temizle", "Clear"), fontSize = 12.sp)
                                }
                            }
                        }
                    } else {
                        OutlinedTextField(
                            value = incomingUri,
                            onValueChange = { incomingUri = it },
                            label = { Text(trEnNow("Davet Bağlantısı (piristu://i/...)", "Invite Link (piristu://i/...)")) },
                            placeholder = { Text(trEnNow("Bağlantıyı veya mesajı yapıştırın...", "Paste invite link or message...")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    // Live cryptographic signature & kind preview badge!
                    inviteValidationError?.let { err ->
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.errorContainer,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = "⚠ $err",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            )
                        }
                    } ?: invitePreview?.let { prev ->
                        val kindLabel = if (prev.kind == "group") {
                            trEnNow("Grup Daveti", "Group Invite")
                        } else {
                            trEnNow("Kişi Daveti", "Contact Invite")
                        }
                        val fmtLabel = if (prev.format == "compact") {
                            trEnNow("Kısa PQ", "Compact PQ")
                        } else {
                            trEnNow("Çevrimdışı Tam PQ", "Offline Full PQ")
                        }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = ext.verifiedGreen.copy(alpha = 0.14f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = "✓ $kindLabel · ${prev.displayName.ifBlank { trEnNow("Doğrulanmış", "Verified") }} ($fmtLabel)",
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.SemiBold,
                                color = ext.verifiedGreen,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            )
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                val rawClip = cm?.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
                                val extracted = SecureMediaAndNfcManager.extractPairingUri(rawClip)
                                incomingUri = extracted ?: rawClip.trim()
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(trEnNow("Yapıştır", "Paste"), maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                showAcceptDialog = false
                                showQrScanner = true
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(trEnNow("QR Tara", "Scan QR"), maxLines = 1)
                        }
                    }
                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            inviteCardPicker.launch(arrayOf("text/*", "application/octet-stream", "*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(trEnNow("Çevrimdışı Kart Dosyası Seç (.shadowcard)", "Select Offline Card File (.shadowcard)"), fontSize = 12.sp)
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = canSubmit,
                    onClick = {
                        val extracted = SecureMediaAndNfcManager.extractPairingUri(incomingUri) ?: incomingUri.trim()
                        if (extracted.isNotBlank()) {
                            onAcceptInvite(extracted, nicknameInput.trim(), false)
                            incomingUri = ""
                            nicknameInput = ""
                            showAcceptDialog = false
                        }
                    },
                ) {
                    Text(
                        if (invitePreview?.kind == "group") trEnNow("Gruba Katıl", "Join Group")
                        else trEnNow("Kişiyi Ekle", "Add Contact")
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    incomingUri = ""
                    nicknameInput = ""
                    invitePreview = null
                    inviteValidationError = null
                    showAcceptDialog = false
                }) { Text(trEnNow("İptal", "Cancel")) }
            },
        )
    }

    if (nfcInfoVisible) {
        val lifecycleOwner = LocalLifecycleOwner.current
        var resumeTick by remember { mutableIntStateOf(0) }
        DisposableEffect(lifecycleOwner) {
            val obs = LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_RESUME) resumeTick++
            }
            lifecycleOwner.lifecycle.addObserver(obs)
            onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
        }
        val nfcAdapter = remember(context, resumeTick) { runCatching { NfcAdapter.getDefaultAdapter(context) }.getOrNull() }
        val nfcEnabled = nfcAdapter?.isEnabled == true
        var isSenderBroadcastMode by remember { mutableStateOf(true) }
        val activeUri = generatedInviteBundle?.uri

        // Fix Android NFC HCE vs ReaderMode hardware deadlock:
        // Sender disables polling-only ReaderMode so HCE card emulation responds; Receiver keeps ReaderMode!
        LaunchedEffect(activeUri, nfcInfoVisible, isSenderBroadcastMode) {
            if (nfcInfoVisible) {
                if (isSenderBroadcastMode && !activeUri.isNullOrBlank()) {
                    ShadowHcePairingService.activePairingUri = activeUri
                    VaultSessionManager.setHceBroadcastMode(true)
                } else {
                    VaultSessionManager.setHceBroadcastMode(false)
                }
            }
        }
        DisposableEffect(Unit) {
            onDispose { VaultSessionManager.setHceBroadcastMode(false) }
        }
        AlertDialog(
            onDismissRequest = { nfcInfoVisible = false },
            title = { Text(trEnNow("NFC ile Anlık Eşleşme", "Instant NFC Tap-to-Pair"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    when {
                        nfcAdapter == null -> {
                            Text(
                                trEnNow(
                                    "Bu cihazda NFC donanımı bulunmuyor. Bunun yerine Sabit QR Kod veya Davet Bağlantısını kullanabilirsiniz.",
                                    "This device does not have NFC hardware. Use Static QR Code or Invite Link instead."
                                )
                            )
                        }
                        !nfcEnabled -> {
                            Text(
                                trEnNow(
                                    "NFC şu anda kapalı. Telefonunuzun ayarlarından NFC'yi açtıktan sonra iki cihazı arka arkaya dokundurun.",
                                    "NFC is currently turned off. Enable NFC in Android Settings, then hold two phones back-to-back."
                                )
                            )
                            OutlinedButton(
                                onClick = {
                                    VaultSessionManager.markSystemPickerLaunched()
                                    runCatching { context.startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) }
                                        .onFailure { VaultSessionManager.markSystemPickerFinished() }
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(trEnNow("NFC Ayarlarını Aç", "Open NFC Settings"))
                            }
                        }
                        else -> {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = isSenderBroadcastMode,
                                    onClick = { isSenderBroadcastMode = true },
                                    label = { Text(trEnNow("Gönder (HCE)", "Send (HCE)")) },
                                )
                                FilterChip(
                                    selected = !isSenderBroadcastMode,
                                    onClick = { isSenderBroadcastMode = false },
                                    label = { Text(trEnNow("Al (Okuyucu)", "Receive (Reader)")) },
                                )
                            }
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = ext.verifiedGreen.copy(alpha = 0.14f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = if (!isSenderBroadcastMode) {
                                        trEnNow(
                                            "✓ NFC Alıcı Modu Aktif\nGönderici telefonun arkasını bu telefona yaklaştırın!",
                                            "✓ NFC Reader Mode Active\nHold the sender phone back-to-back against this device!"
                                        )
                                    } else if (!activeUri.isNullOrBlank()) {
                                        trEnNow(
                                            "✓ NFC HCE Gönderici Hazır (${activeUri.length} B · 90 sn)\nAlıcı telefonu arka arkaya yaklaştırın!",
                                            "✓ NFC HCE Sender Armed (${activeUri.length} B · 90s)\nHold the receiving phone back-to-back!"
                                        )
                                    } else {
                                        trEnNow("⏳ Davet anahtarı hazırlanıyor...", "⏳ Preparing invite key...")
                                    },
                                    color = ext.verifiedGreen,
                                    fontWeight = FontWeight.SemiBold,
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(12.dp),
                                )
                            }
                            Text(
                                trEnNow(
                                    "İki telefon eşleşirken biri Gönder (HCE), diğeri Al (Okuyucu) modunda olmalıdır; davet otomatik ve yüz yüze doğrulanmış olarak aktarılır.",
                                    "When pairing two phones, set one to Send (HCE) and the other to Receive (Reader); your Post-Quantum invite transfers automatically as verified."
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            },
            dismissButton = if (nfcEnabled) {
                {
                    TextButton(onClick = { onEnsureInvite(true) }) {
                        Text(trEnNow("Pencereyi Yenile", "Refresh Window"))
                    }
                }
            } else null,
            confirmButton = {
                TextButton(onClick = { nfcInfoVisible = false }) { Text(trEnNow("Kapat", "Close")) }
            },
        )
    }
}
