package org.shadow.app.ui.contacts

import org.shadow.app.ui.trEnNow

import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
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
import org.shadow.app.bridge.UiContact
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.components.EmptyStateView
import org.shadow.app.ui.components.QrCodeScannerOverlay
import org.shadow.app.ui.components.QrProfileCardDialog
import org.shadow.app.ui.components.ShadowAvatar

/**
 * Friendly WhatsApp / Signal Contacts Tab (`Kişiler`) with Favorites strip,
 * Alphabetical directory, Visual QR Invite Card, 1-Tap Clipboard Detect, and NFC Pairing.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ContactsScreen(
    contacts: List<UiContact>,
    generatedInviteUri: String?,
    onCreateInvite: () -> Unit,
    onAcceptInvite: (uri: String, nickname: String, qrVerified: Boolean) -> Unit,
    onOpenChatWithContact: (UiContact) -> Unit,
    onOpenContactInfo: (UiContact) -> Unit,
    onStartVoiceCall: (String) -> Unit,
    openAddSheetInitially: Boolean = false,
    onConsumeAddSheetTrigger: () -> Unit = {},
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var searchQuery by remember { mutableStateOf("") }
    var showAddSheet by remember { mutableStateOf(false) }
    var showMyQrCard by remember { mutableStateOf(false) }
    var showQrScanner by remember { mutableStateOf(false) }
    var showAcceptDialog by remember { mutableStateOf(false) }
    var incomingUri by remember { mutableStateOf("") }
    var nicknameInput by remember { mutableStateOf("") }
    var nfcInfoVisible by remember { mutableStateOf(false) }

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
                if (!txt.isNullOrBlank()) incomingUri = txt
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
            title = trEnNow("Kişi Davet QR Kodunu Tara", "Scan Contact Invite QR Code"),
            onQrScanned = { rawScanned ->
                showQrScanner = false
                val scanned = rawScanned.trim().let {
                    if (it.startsWith("piristu://")) "shadow://" + it.removePrefix("piristu://") else it
                }
                if (scanned.startsWith("shadow://invite/")) {
                    onAcceptInvite(scanned, "", true)
                } else {
                    incomingUri = scanned
                    showAcceptDialog = true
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
                    IconButton(onClick = {
                        onCreateInvite()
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
                    supportingContent = { Text(trEnNow("Arkadaşınız QR kodunuzu tarayarak veya davet bağlantısıyla sizi eklesin", "Let a friend add you by scanning your QR code or opening your invite link")) },
                    leadingContent = { Icon(Icons.Rounded.QrCode, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        onCreateInvite()
                        showMyQrCard = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Kamera ile QR Kod Tara", "Scan QR Code with Camera"), fontWeight = FontWeight.Medium) },
                    supportingContent = { Text(trEnNow("Arkadaşınızın ekranındaki QR kodu kamerayla tarayarak yüz yüze doğrulayın", "Scan your friend’s QR code in person for verified pairing")) },
                    leadingContent = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        showQrScanner = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Davet Bağlantısı ile Ekle", "Add via Invite Link"), fontWeight = FontWeight.Medium) },
                    supportingContent = { Text(trEnNow("Size gönderilen davet bağlantısını panodan tek tıkla kabul edin", "Accept an invite link from your clipboard in one tap")) },
                    leadingContent = { Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        // Auto-detect invite from clipboard for 1-tap UX (accepts both piristu:// and shadow://)
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        val rawClip = cm?.primaryClip?.getItemAt(0)?.text?.toString().orEmpty().trim()
                        val clip = if (rawClip.startsWith("piristu://")) {
                            "shadow://" + rawClip.removePrefix("piristu://")
                        } else {
                            rawClip
                        }
                        if (clip.startsWith("shadow://invite/")) {
                            incomingUri = clip
                        }
                        showAcceptDialog = true
                    },
                )
                ListItem(
                    headlineContent = { Text(trEnNow("NFC ile Dokundurarak Eşleş", "Tap-to-Pair via NFC"), fontWeight = FontWeight.Medium) },
                    supportingContent = { Text(trEnNow("İki telefonu arka arkaya yaklaştırın, yüz yüze doğrulama otomatik yapılsın", "Hold two phones back-to-back for automatic verified pairing")) },
                    leadingContent = { Icon(Icons.Rounded.Nfc, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable {
                        showAddSheet = false
                        nfcInfoVisible = true
                    },
                )
            }
        }
    }

    if (showMyQrCard) {
        QrProfileCardDialog(
            title = trEnNow("Kişisel Davet Kartım", "My Personal Invite Card"),
            subtitle = trEnNow("Bu QR kodu arkadaşınıza okutun veya Paylaş butonuyla güvenli davet bağlantısı gönderin.", "Show this QR code to your contact or tap Share to send an encrypted invite link."),
            payloadUri = generatedInviteUri ?: "shadow://invite/hazirlaniyor",
            onRegenerate = onCreateInvite,
            onDismiss = { showMyQrCard = false },
        )
    }

    if (showAcceptDialog) {
        AlertDialog(
            onDismissRequest = { showAcceptDialog = false },
            title = { Text(trEnNow("Davet Kabul Et", "Accept Invite"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = nicknameInput,
                        onValueChange = { nicknameInput = it },
                        label = { Text(trEnNow("Kişi Adı (İsteğe bağlı)", "Contact Name (Optional)")) },
                        placeholder = { Text(trEnNow("Örn. Ahmet", "e.g., Alex")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (incomingUri.length > 512) {
                        androidx.compose.material3.Surface(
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
                                    text = trEnNow("✓ Davet Kartı Yüklendi (${(incomingUri.length + 512) / 1024} KB · Quad-PQXDH)", "✓ Invite Card Loaded (${(incomingUri.length + 512) / 1024} KB · Quad-PQXDH)"),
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
                            label = { Text(trEnNow("Davet Bağlantısı", "Invite Link")) },
                            placeholder = { Text(trEnNow("Panodan yapıştırın...", "Paste from clipboard...")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            val clip = cm?.primaryClip?.getItemAt(0)?.text?.toString().orEmpty().trim()
                            if (clip.isNotBlank()) incomingUri = clip
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEnNow("Panodan Yapıştır", "Paste from Clipboard"))
                    }
                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            inviteCardPicker.launch(arrayOf("text/*", "application/octet-stream", "*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(trEnNow("Kart Dosyası Seç (.shadowcard)", "Select Card File (.shadowcard)"))
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        if (incomingUri.isNotBlank()) {
                            onAcceptInvite(incomingUri.trim(), nicknameInput.trim(), false)
                            incomingUri = ""
                            nicknameInput = ""
                            showAcceptDialog = false
                        }
                    },
                ) { Text(trEnNow("Kişiyi Ekle", "Add Contact")) }
            },
            dismissButton = {
                TextButton(onClick = { showAcceptDialog = false }) { Text(trEnNow("İptal", "Cancel")) }
            },
        )
    }

    if (nfcInfoVisible) {
        AlertDialog(
            onDismissRequest = { nfcInfoVisible = false },
            title = { Text(trEnNow("NFC ile Eşleşme", "NFC Tap-to-Pair"), fontWeight = FontWeight.Bold) },
            text = {
                Text(trEnNow("Telefonunuzun NFC özelliği açıkken arkadaşınızın telefonuyla arka arkaya dokundurun. Kişi otomatik olarak doğrulanmış şekilde eklenecektir.", "With NFC enabled, hold your phone back-to-back with your contact’s device. They will be added automatically as verified."))
            },
            confirmButton = {
                TextButton(onClick = { nfcInfoVisible = false }) { Text(trEnNow("Anladım", "Got It")) }
            },
        )
    }
}
