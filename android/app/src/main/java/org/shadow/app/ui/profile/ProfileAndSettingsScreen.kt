package org.shadow.app.ui.profile

import android.graphics.BitmapFactory
import android.util.Base64
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Bookmark
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.CloudUpload
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.QrCode
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiChatFolder
import org.shadow.app.bridge.UiContact
import org.shadow.app.bridge.UiLinkedDevice
import org.shadow.app.bridge.UiRecoveryExport
import org.shadow.app.bridge.UiSelfProfile
import org.shadow.app.bridge.UiStarredMessage
import org.shadow.app.bridge.UiStorageStats
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.ui.trEn
import org.shadow.app.security.VaultSessionManager
import androidx.compose.runtime.rememberCoroutineScope
import org.shadow.app.ui.components.QrProfileCardDialog
import org.shadow.app.ui.components.ShadowAvatar
import org.shadow.app.ui.components.formatReadableBytes
import org.shadow.app.ui.theme.LocalShadowColors
import org.shadow.app.ui.theme.ShadowAccentPalette
import org.shadow.app.ui.theme.ShadowThemeMode
import java.util.UUID

private enum class ProfileSubPage {
    Main,
    StarredMessages,
    Folders,
    Appearance,
    Notifications,
    PrivacyAndSecurity,
    StorageAndBackup,
}

/**
 * Rich Modern Consumer Profile & Settings Hub (`Profil` Tab — WhatsApp / Telegram / Signal UX).
 * Keeps 100% of SHADOW-Ω defenses active silently in background while offering an optional
 * "Gelişmiş Güvenlik Görünümü" toggle for users who want to inspect technical mixnet/Omega panels.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileAndSettingsScreen(
    selfProfile: UiSelfProfile,
    selfAvatarBytes: ByteArray?,
    inviteUri: String?,
    starredMessages: List<UiStarredMessage>,
    folders: List<UiChatFolder>,
    blockedContacts: List<UiContact>,
    storageStats: UiStorageStats = UiStorageStats(),
    onUpdateProfile: (
        displayName: String?,
        bio: String?,
        handle: String?,
        avatarBytes: ByteArray?,
        themeMode: String?,
        accentPalette: String?,
        fontScale: Float?,
        expertMode: Boolean?,
        camouflageMode: String?,
        defaultDisappearingSecs: Long?,
        clearDisappearing: Boolean,
        voiceAnonymizerDefault: Boolean?,
    ) -> Unit,
    onUpdateBehaviorPrefs: (
        hideNotificationPreviews: Boolean?,
        callVibrationEnabled: Boolean?,
        autoLockTimeoutSecs: Long?,
    ) -> Unit = { _, _, _ -> },
    onUpdateLanguage: (String) -> Unit = {},
    onCreateInvite: () -> Unit,
    onOpenSavedMessages: () -> Unit,
    onOpenConversationById: (String) -> Unit,
    onSaveFolders: (List<UiChatFolder>) -> Unit,
    onUnblockContact: (String) -> Unit,
    onOpenExpertNetworkSettings: () -> Unit,
    onOpenExpertOmegaShield: () -> Unit,
    onLockAppNow: () -> Unit,
    onEmergencyResetConfirmed: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ext = LocalShadowColors.current
    var subPage by remember { mutableStateOf(ProfileSubPage.Main) }
    var showEditProfileDialog by remember { mutableStateOf(false) }
    var showMyQrCard by remember { mutableStateOf(false) }

    BackHandler(enabled = subPage != ProfileSubPage.Main) {
        subPage = ProfileSubPage.Main
    }

    val avatarBitmap = remember(selfAvatarBytes) {
        selfAvatarBytes?.let { runCatching { BitmapFactory.decodeByteArray(it, 0, it.size) }.getOrNull() }
    }
    val avatarPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val raw = withContext(ShadowDispatchers.CryptoIo) {
                    runCatching { context.contentResolver.openInputStream(uri)?.use { it.readBytes() } }.getOrNull()
                }
                if (raw != null && raw.isNotEmpty()) {
                    val clean = org.shadow.app.service.IsolatedCdrService.sanitizeInIsolatedSandbox(context, raw, "avatar.png")
                    raw.fill(0)
                    if (clean != null && clean.isNotEmpty()) {
                        onUpdateProfile(null, null, null, clean, null, null, null, null, null, null, false, null)
                    } else {
                        android.widget.Toast.makeText(context, "Profil görseli CDR güvenlik taramasından geçemedi", android.widget.Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    when (subPage) {
        ProfileSubPage.StarredMessages -> {
            SubPageScaffold(title = "Yıldızlı Mesajlar", onBack = { subPage = ProfileSubPage.Main }) {
                if (starredMessages.isEmpty()) {
                    Text(
                        text = "Önemli mesajlara uzun basıp Yıldızla diyerek burada toplayabilirsiniz.",
                        color = ext.mutedText,
                        modifier = Modifier.padding(16.dp),
                    )
                } else {
                    starredMessages.forEach { item ->
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onOpenConversationById(item.conversationIdHex) },
                        ) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(item.conversationTitle, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary, fontSize = 13.sp)
                                Text(item.message.text.ifBlank { item.message.filename ?: "Medya" })
                            }
                        }
                    }
                }
            }
            return
        }

        ProfileSubPage.Folders -> {
            var newFolderName by remember { mutableStateOf("") }
            var includeDms by remember { mutableStateOf(true) }
            var includeGroups by remember { mutableStateOf(true) }
            var unreadOnly by remember { mutableStateOf(false) }

            SubPageScaffold(title = "Sohbet Klasörleri", onBack = { subPage = ProfileSubPage.Main }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Yeni Klasör Ekle", fontWeight = FontWeight.Bold)
                        OutlinedTextField(
                            value = newFolderName,
                            onValueChange = { newFolderName = it },
                            label = { Text("Klasör Adı (Örn. İş, Aile)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(selected = includeDms, onClick = { includeDms = !includeDms }, label = { Text("Kişiler") })
                            FilterChip(selected = includeGroups, onClick = { includeGroups = !includeGroups }, label = { Text("Gruplar") })
                            FilterChip(selected = unreadOnly, onClick = { unreadOnly = !unreadOnly }, label = { Text("Okunmamış") })
                        }
                        Button(
                            onClick = {
                                if (newFolderName.trim().isNotEmpty()) {
                                    val updated = folders + UiChatFolder(
                                        folderId = UUID.randomUUID().toString().take(8),
                                        title = newFolderName.trim(),
                                        includeDms = includeDms,
                                        includeGroups = includeGroups,
                                        unreadOnly = unreadOnly,
                                    )
                                    onSaveFolders(updated)
                                    newFolderName = ""
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("Klasörü Kaydet") }
                    }
                }
                folders.forEach { folder ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        ListItem(
                            headlineContent = { Text(folder.title, fontWeight = FontWeight.SemiBold) },
                            leadingContent = { Icon(Icons.Rounded.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                            trailingContent = {
                                IconButton(onClick = { onSaveFolders(folders.filterNot { it.folderId == folder.folderId }) }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Sil", tint = ext.dangerRed)
                                }
                            },
                        )
                    }
                }
            }
            return
        }

        ProfileSubPage.Appearance -> {
            var fontScaleSlider by remember(selfProfile.fontScale) { mutableFloatStateOf(selfProfile.fontScale) }
            SubPageScaffold(title = "Görünüm ve Sohbetler", onBack = { subPage = ProfileSubPage.Main }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Tema Seçimi", fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            ShadowThemeMode.entries.forEach { mode ->
                                FilterChip(
                                    selected = selfProfile.themeMode == mode.wireKey,
                                    onClick = {
                                        onUpdateProfile(null, null, null, null, mode.wireKey, null, null, null, null, null, false, null)
                                    },
                                    label = { Text(mode.displayLabel) },
                                )
                            }
                        }

                        HorizontalDivider()
                        Text("Sohbet Balonu ve Vurgu Rengi", fontWeight = FontWeight.Bold)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            ShadowAccentPalette.entries.forEach { pal ->
                                val selected = selfProfile.accentPalette == pal.wireKey
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Box(
                                        modifier = Modifier
                                            .size(38.dp)
                                            .clip(CircleShape)
                                            .background(pal.primaryLight)
                                            .border(
                                                width = if (selected) 3.dp else 0.dp,
                                                color = if (selected) MaterialTheme.colorScheme.onSurface else Color.Transparent,
                                                shape = CircleShape,
                                            )
                                            .clickable {
                                                onUpdateProfile(null, null, null, null, null, pal.wireKey, null, null, null, null, false, null)
                                            }
                                    )
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Text(pal.displayLabel.substringBefore(" "), fontSize = 11.sp)
                                }
                            }
                        }

                        HorizontalDivider()
                        Text(trEn("Yazı Boyutu (${(fontScaleSlider * 100).toInt()}%)", "Font Size (${(fontScaleSlider * 100).toInt()}%)"), fontWeight = FontWeight.Bold)
                        Slider(
                            value = fontScaleSlider,
                            onValueChange = { fontScaleSlider = it },
                            onValueChangeFinished = {
                                onUpdateProfile(null, null, null, null, null, null, fontScaleSlider, null, null, null, false, null)
                            },
                            valueRange = 0.85f..1.30f,
                        )

                        HorizontalDivider()
                        Text(trEn("Uygulama Dili / Language", "App Language / Dil"), fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = selfProfile.languageCode.equals("tr", ignoreCase = true),
                                onClick = { onUpdateLanguage("tr") },
                                label = { Text("Türkçe (TR)") },
                            )
                            FilterChip(
                                selected = selfProfile.languageCode.equals("en", ignoreCase = true),
                                onClick = { onUpdateLanguage("en") },
                                label = { Text("English (EN)") },
                            )
                        }
                    }
                }
            }
            return
        }

        ProfileSubPage.Notifications -> {
            SubPageScaffold(title = "Bildirimler ve Sesler", onBack = { subPage = ProfileSubPage.Main }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column {
                        ListItem(
                            headlineContent = { Text("Kilit Ekranında Mesaj Önizlemesini Gizle") },
                            supportingContent = { Text("Yalnızca \"Yeni mesaj\" gösterir, gönderen ve içerik gizlenir") },
                            trailingContent = {
                                Switch(
                                    checked = selfProfile.hideNotificationPreviews,
                                    onCheckedChange = { onUpdateBehaviorPrefs(it, null, null) },
                                )
                            },
                        )
                        HorizontalDivider()
                        ListItem(
                            headlineContent = { Text("Arama Zil Sesi ve Titreşim") },
                            trailingContent = {
                                Switch(
                                    checked = selfProfile.callVibrationEnabled,
                                    onCheckedChange = { onUpdateBehaviorPrefs(null, it, null) },
                                )
                            },
                        )
                    }
                }
            }
            return
        }

        ProfileSubPage.PrivacyAndSecurity -> {
            var confirmResetDialog by remember { mutableStateOf(false) }
            SubPageScaffold(title = "Gizlilik ve Güvenlik", onBack = { subPage = ProfileSubPage.Main }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Varsayılan Kaybolan Mesaj Süresi", fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(null to "Kapalı", 86_400L to "24 Saat", 604_800L to "7 Gün", 7_776_000L to "90 Gün").forEach { (secs, label) ->
                                FilterChip(
                                    selected = selfProfile.defaultDisappearingSecs == secs,
                                    onClick = {
                                        onUpdateProfile(null, null, null, null, null, null, null, null, null, secs, secs == null, null)
                                    },
                                    label = { Text(label) },
                                )
                            }
                        }

                        HorizontalDivider()
                        Text("Otomatik Kilitlenme Süresi", fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(0L to "Anında", 60L to "1 dk", 300L to "5 dk", 900L to "15 dk").forEach { (secs, label) ->
                                FilterChip(
                                    selected = selfProfile.autoLockTimeoutSecs == secs,
                                    onClick = { onUpdateBehaviorPrefs(null, null, secs) },
                                    label = { Text(label) },
                                )
                            }
                        }

                        HorizontalDivider()
                        Text(trEn("Ölü-Adam Otomatik İmha Süresi", "Dead-Man Auto-Wipe Inactivity TTL"), fontWeight = FontWeight.Bold)
                        var selectedDeadman by remember { mutableStateOf<Long?>(selfProfile.deadmanInactivityTtlSecs) }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(null to trEn("Kapalı", "Off"), 604_800L to "7g", 2_592_000L to "30g", 7_776_000L to "90g").forEach { (secs, label) ->
                                FilterChip(
                                    selected = selectedDeadman == secs,
                                    onClick = {
                                        selectedDeadman = secs
                                        scope.launch(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.setDeadmanInactivityTtl(secs)
                                        }
                                    },
                                    label = { Text(label) },
                                )
                            }
                        }

                        HorizontalDivider()
                        var usbWipeEnabled by remember { mutableStateOf(DeviceSecurityShield.isUsbWipeWhenLockedEnabled(context)) }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(trEn("Kilitli USB Veri Kablosunda İmha", "Wipe on Locked USB Data Cable"), fontWeight = FontWeight.Medium)
                                Text(trEn("Kasa kilitliyken USB veri bağlantısında StrongBox+Disk imhası", "Triggers StrongBox+Disk wipe if USB data connects while locked"), fontSize = 12.sp, color = ext.mutedText)
                            }
                            Switch(
                                checked = usbWipeEnabled,
                                onCheckedChange = { enabled ->
                                    usbWipeEnabled = enabled
                                    DeviceSecurityShield.setUsbWipeWhenLockedEnabled(context, enabled)
                                    scope.launch(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.setUsbWipeWhenLocked(enabled)
                                    }
                                },
                            )
                        }

                        HorizontalDivider()
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Sesli Aramada Varsayılan Ses Gizleyici", fontWeight = FontWeight.Medium)
                                Text("Ses tonunuzu karşı tarafa yumuşak biçimde değiştirerek iletir", fontSize = 12.sp, color = ext.mutedText)
                            }
                            Switch(
                                checked = selfProfile.voiceAnonymizerDefault,
                                onCheckedChange = {
                                    onUpdateProfile(null, null, null, null, null, null, null, null, null, null, false, it)
                                },
                            )
                        }

                        HorizontalDivider()
                        // User Choice #3: Default-ON Built-in Zero-Log Private Keyboard toggle
                        var secKbDefault by remember(selfProfile.useSecureKeyboardDefault) {
                            mutableStateOf(selfProfile.useSecureKeyboardDefault)
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Varsayılan Dahili Sıfır-Log Klavye", fontWeight = FontWeight.Medium)
                                Text("Gboard/sistem klavyesi yerine sohbetlerde gizli klavyeyi açar", fontSize = 12.sp, color = ext.mutedText)
                            }
                            Switch(
                                checked = secKbDefault,
                                onCheckedChange = { enabled ->
                                    secKbDefault = enabled
                                    scope.launch(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.updateSelfProfile(useSecureKeyboardDefault = enabled)
                                    }
                                },
                            )
                        }

                        HorizontalDivider()
                        // User Choice #3: Zero-Export /Downloads Lock toggle (Locked by default!)
                        var allowExport by remember(selfProfile.allowPlaintextMediaExport) {
                            mutableStateOf(selfProfile.allowPlaintextMediaExport)
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Şifresiz /Downloads Dışa Aktarım Kilidi", fontWeight = FontWeight.Medium)
                                Text(
                                    if (!allowExport) "KİLİTLİ: Fotoğraf/dosyalar yalnızca uygulama içi RAM görüntüleyicide açılır"
                                    else "AÇIK: Dosyalar /Downloads klasörüne şifresiz kaydedilebilir (Adli Risk!)",
                                    fontSize = 12.sp,
                                    color = if (!allowExport) MaterialTheme.colorScheme.primary else ext.dangerRed,
                                )
                            }
                            Switch(
                                checked = !allowExport,
                                onCheckedChange = { locked ->
                                    allowExport = !locked
                                    scope.launch(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.updateSelfProfile(allowPlaintextMediaExport = !locked)
                                    }
                                },
                            )
                        }

                        HorizontalDivider()
                        // FAZ 4: Codec2 700C / 1200 / ADPCM Invisible In-Cover Voice Mode Selector
                        var voiceCodec by remember(selfProfile.voiceCodecMode) {
                            mutableStateOf(selfProfile.voiceCodecMode)
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Sesli Mesaj Kodeği (Örtü-İçi Görünmez Ses)", fontWeight = FontWeight.Medium)
                            Text("Codec2 700C: 25+ sn ses tek bir 4096B örtü hücresine sığar (0 trafik artışı)", fontSize = 11.sp, color = ext.mutedText)
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    "codec2_700c" to "Codec2 700C",
                                    "codec2_1200" to "Codec2 1200",
                                    "adpcm_cbr" to "ADPCM HD",
                                ).forEach { (id, lbl) ->
                                    FilterChip(
                                        selected = voiceCodec == id,
                                        onClick = {
                                            voiceCodec = id
                                            scope.launch(ShadowDispatchers.CryptoIo) {
                                                ShadowCoreBridge.updateSelfProfile(voiceCodecMode = id)
                                            }
                                        },
                                        label = { Text(lbl, fontSize = 11.sp) },
                                    )
                                }
                            }
                        }

                        // FAZ 6: Live Dead-Man Inactivity Auto-Shred TTL status display
                        selfProfile.deadmanInactivityTtlSecs?.takeIf { it > 0L }?.let { ttlSecs ->
                            HorizontalDivider()
                            val days = ttlSecs / 86_400L
                            val hours = (ttlSecs % 86_400L) / 3600L
                            Text(
                                text = "⏳ Dead-Man Otomatik İmha Aktif: ${if (days > 0) "${days} gün" else "${hours} saat"} giriş yapılmazsa kasa kendini kalıcı imha eder.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    }
                }

                // App Launcher Camouflage (Friendly language)
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Rounded.VisibilityOff, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            Text("Uygulama İkonunu Gizle", fontWeight = FontWeight.Bold)
                        }
                        Text(
                            text = "Ana ekranda uygulamayı Hesap Makinesi veya Not Defteri gibi gösterebilirsiniz. Hesap Makinesinde gizli kodu (1337*42=) yazdığınızda sohbetleriniz açılır.",
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf(
                                Triple("SHADOW", "Piristu", CamouflageMode.SHADOW),
                                Triple("CALCULATOR", "Hesap Makinesi", CamouflageMode.CALCULATOR),
                                Triple("NOTES", "Notlar", CamouflageMode.NOTES),
                            ).forEach { (key, label, mode) ->
                                FilterChip(
                                    selected = selfProfile.camouflageLauncherMode == key,
                                    onClick = {
                                        AppCamouflageManager.applyCamouflage(context, mode)
                                        onUpdateProfile(null, null, null, null, null, null, null, null, key, null, false, null)
                                    },
                                    label = { Text(label) },
                                )
                            }
                        }
                    }
                }

                // Blocked Contacts
                if (blockedContacts.isNotEmpty()) {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Engellenen Kişiler (${blockedContacts.size})", fontWeight = FontWeight.Bold)
                            blockedContacts.forEach { bc ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(bc.displayName)
                                    TextButton(onClick = { onUnblockContact(bc.idHex) }) { Text("Engeli Kaldır") }
                                }
                            }
                        }
                    }
                }

                // Optional Expert Mode Toggle
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column {
                        ListItem(
                            headlineContent = { Text("Gelişmiş Güvenlik Görünümü (Uzman Modu)", fontWeight = FontWeight.Medium) },
                            supportingContent = { Text("İsteğe bağlı teknik ağ rotası ve hava-boşluğu (Air-Gap) araçlarını gösterir") },
                            leadingContent = { Icon(Icons.Rounded.Tune, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                            trailingContent = {
                                Switch(
                                    checked = selfProfile.expertModeEnabled,
                                    onCheckedChange = {
                                        onUpdateProfile(null, null, null, null, null, null, null, it, null, null, false, null)
                                    },
                                )
                            },
                        )
                        if (selfProfile.expertModeEnabled) {
                            HorizontalDivider()
                            ListItem(
                                headlineContent = { Text("Ağ Rotası & Bağlantı Detayları") },
                                trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                                modifier = Modifier.clickable(onClick = onOpenExpertNetworkSettings),
                            )
                            HorizontalDivider()
                            ListItem(
                                headlineContent = { Text("Piristu Kalkan & Air-Gap QR Araçları") },
                                trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                                modifier = Modifier.clickable(onClick = onOpenExpertOmegaShield),
                            )
                        }
                    }
                }

                // Lock & Protected Reset
                OutlinedButton(
                    onClick = onLockAppNow,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Rounded.Lock, contentDescription = null)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Uygulamayı Şimdi Kilitle")
                }
                TextButton(
                    onClick = { confirmResetDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Cihazdaki Tüm Verileri Kalıcı Olarak Sıfırla", color = ext.dangerRed)
                }
            }

            if (confirmResetDialog) {
                AlertDialog(
                    onDismissRequest = { confirmResetDialog = false },
                    title = { Text("Tüm Verileri Sıfırla?", fontWeight = FontWeight.Bold) },
                    text = {
                        Text("Bu işlem geri alınamaz. Cihazdaki tüm sohbetler, kişiler ve dosyalar kalıcı olarak silinecektir.")
                    },
                    confirmButton = {
                        Button(
                            onClick = {
                                confirmResetDialog = false
                                onEmergencyResetConfirmed()
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = ext.dangerRed),
                        ) { Text("Evet, Kalıcı Sıfırla") }
                    },
                    dismissButton = {
                        TextButton(onClick = { confirmResetDialog = false }) { Text("Vazgeç") }
                    },
                )
            }
            return
        }

        ProfileSubPage.StorageAndBackup -> {
            var backupPass by remember { mutableStateOf("") }
            var statusBanner by remember { mutableStateOf<String?>(null) }
            var linkedDevices by remember { mutableStateOf<List<UiLinkedDevice>>(emptyList()) }
            var newDeviceName by remember { mutableStateOf("") }
            var recoveryExport by remember { mutableStateOf<UiRecoveryExport?>(null) }

            androidx.compose.runtime.LaunchedEffect(Unit) {
                linkedDevices = withContext(ShadowDispatchers.CryptoIo) {
                    ShadowCoreBridge.listLinkedDevices()
                }
            }

            val exportLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.CreateDocument("application/octet-stream")
            ) { uri ->
                VaultSessionManager.markSystemPickerFinished()
                if (uri != null && backupPass.length >= 6) {
                    val passCopy = backupPass
                    backupPass = ""
                    scope.launch {
                        val resp = withContext(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.exportBackupShdw(passCopy)
                        }
                        val b64 = resp.optJSONObject("data")?.optString("backup_b64").orEmpty()
                        if (b64.isNotBlank()) {
                            runCatching {
                                context.contentResolver.openOutputStream(uri)?.use { out ->
                                    out.write(Base64.decode(b64, Base64.DEFAULT))
                                }
                                statusBanner = "Şifreli yedek başarıyla kaydedildi."
                            }
                        } else {
                            statusBanner = resp.optString("message", "Yedek oluşturulamadı.")
                        }
                    }
                }
            }

            val importLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.OpenDocument()
            ) { uri ->
                VaultSessionManager.markSystemPickerFinished()
                if (uri != null && backupPass.length >= 6) {
                    val passCopy = backupPass
                    backupPass = ""
                    scope.launch {
                        val rawBytes = runCatching {
                            context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        }.getOrNull()
                        if (rawBytes != null) {
                            val b64 = Base64.encodeToString(rawBytes, Base64.NO_WRAP)
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.importBackupShdw(b64, passCopy)
                            }
                            statusBanner = if (resp.optString("status") == "ok") {
                                "Yedek başarıyla geri yüklendi."
                            } else {
                                resp.optString("message", "Parola hatalı veya dosya bozuk.")
                            }
                        }
                    }
                }
            }

            SubPageScaffold(title = "Veri, Yedekleme & Cihaz Taşıma", onBack = { subPage = ProfileSubPage.Main }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Cihaz İçi Depolama Özeti", fontWeight = FontWeight.Bold)
                        Text(
                            text = "${storageStats.conversationCount} sohbet · ${storageStats.messageCount} mesaj · ${storageStats.mediaItemCount} medya (${formatReadableBytes(storageStats.totalMediaBytes)}) · ${storageStats.activeStoryCount} aktif durum",
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                    }
                }

                // Multi-Device Linking Card
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Bağlı Cihazlar (${linkedDevices.size})", fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(
                                value = newDeviceName,
                                onValueChange = { newDeviceName = it },
                                label = { Text("Cihaz adı (Örn. Tablet)") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            Button(
                                onClick = {
                                    val name = newDeviceName.trim()
                                    if (name.isNotEmpty()) {
                                        newDeviceName = ""
                                        scope.launch {
                                            withContext(ShadowDispatchers.CryptoIo) {
                                                ShadowCoreBridge.linkSecondaryDevice(name)
                                            }
                                            linkedDevices = withContext(ShadowDispatchers.CryptoIo) {
                                                ShadowCoreBridge.listLinkedDevices()
                                            }
                                        }
                                    }
                                }
                            ) { Text("Ekle") }
                        }
                        linkedDevices.forEach { dev ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text("${dev.deviceName} · Seq #${dev.lastSyncSeq}", style = MaterialTheme.typography.bodySmall)
                                TextButton(onClick = {
                                    scope.launch {
                                        withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.revokeLinkedDevice(dev.deviceIdHex)
                                        }
                                        linkedDevices = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.listLinkedDevices()
                                        }
                                    }
                                }) { Text("Kaldır", color = ext.dangerRed) }
                            }
                        }
                    }
                }

                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Çevrimdışı Yedek & Shamir (2/3) Anahtar Kurtarma", fontWeight = FontWeight.Bold)
                        Text(
                            text = "Sohbetleriniz hiçbir bulut sunucusuna yüklenmez. Yeni cihaza geçiş veya StrongBox bozulmasına karşı 2-of-3 Shamir kurtarma payları oluşturabilirsiniz.",
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                        OutlinedTextField(
                            value = backupPass,
                            onValueChange = { backupPass = it },
                            label = { Text("Yedek / Taşıma Parolası (En az 6 karakter)") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    VaultSessionManager.markSystemPickerLaunched()
                                    exportLauncher.launch("shadow-yedek.shdw")
                                },
                                enabled = backupPass.length >= 6,
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.CloudUpload, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Yedek Oluştur")
                            }
                            OutlinedButton(
                                onClick = {
                                    VaultSessionManager.markSystemPickerLaunched()
                                    importLauncher.launch(arrayOf("*/*"))
                                },
                                enabled = backupPass.length >= 6,
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.Restore, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Geri Yükle")
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                val pass = backupPass
                                backupPass = ""
                                scope.launch {
                                    recoveryExport = withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.exportDeviceMigrationRecovery(pass, 2, 3)
                                    }
                                    statusBanner = if (recoveryExport != null) {
                                        "2/3 Shamir kurtarma payları üretildi (herhangi 2 pay hesabınızı kurtarır)."
                                    } else {
                                        "Kurtarma payları üretilemedi."
                                    }
                                }
                            },
                            enabled = backupPass.length >= 6,
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("Shamir (2/3) Cihaz Taşıma Payları Üret") }
                        recoveryExport?.let { rec ->
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                rec.sharesB64.forEachIndexed { idx, fullShare ->
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text(
                                            text = "Pay ${idx + 1} (${fullShare.length} kar.): ${fullShare.take(20)}…${fullShare.takeLast(8)}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = ext.mutedText,
                                            modifier = Modifier.weight(1f),
                                        )
                                        TextButton(onClick = {
                                            org.shadow.app.security.ClipboardGuard.copySensitive(context, "shadow_shamir_${idx + 1}", fullShare)
                                            statusBanner = "Pay ${idx + 1} TAMAMI panoya kopyalandı (30 sn sonra otomatik silinir)."
                                        }) { Text("Tam Kopyala", fontSize = 11.sp) }
                                    }
                                }
                            }
                        }
                        if (statusBanner != null) {
                            Text(statusBanner!!, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            return
        }

        ProfileSubPage.Main -> {}
    }

    // MAIN PROFILE & SETTINGS HUB
    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = { Text("Profil", fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = {
                        onCreateInvite()
                        showMyQrCard = true
                    }) {
                        Icon(Icons.Rounded.QrCode, contentDescription = "QR Kartım")
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(innerPadding)
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // Top Editable Profile Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(20.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier.clickable {
                            VaultSessionManager.markSystemPickerLaunched()
                            avatarPicker.launch("image/*")
                        },
                        contentAlignment = Alignment.BottomEnd,
                    ) {
                        ShadowAvatar(
                            name = selfProfile.displayName,
                            size = 68.dp,
                            bitmap = avatarBitmap,
                            colorSeed = selfProfile.avatarColorSeed,
                        )
                        Surface(
                            shape = CircleShape,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(24.dp),
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    Icons.Rounded.CameraAlt,
                                    contentDescription = "Fotoğraf değiştir",
                                    tint = MaterialTheme.colorScheme.onPrimary,
                                    modifier = Modifier.size(14.dp),
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = selfProfile.displayName,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        if (selfProfile.handle.isNotBlank()) {
                            Text(
                                text = selfProfile.handle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        Text(
                            text = selfProfile.bio.ifBlank { "Müsait" },
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                    }
                    IconButton(onClick = { showEditProfileDialog = true }) {
                        Icon(Icons.Rounded.Edit, contentDescription = "Profili düzenle")
                    }
                }
            }

            // Quick Access Card (Saved Messages, Starred Messages, Folders)
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column {
                    ListItem(
                        headlineContent = { Text("Kayıtlı Mesajlar", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text("Kişisel şifreli notlarınız ve dosyalarınız") },
                        leadingContent = { Icon(Icons.Rounded.Bookmark, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable(onClick = onOpenSavedMessages),
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text("Yıldızlı Mesajlar", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text("${starredMessages.size} yıldızlı mesaj") },
                        leadingContent = { Icon(Icons.Rounded.Star, contentDescription = null, tint = Color(0xFFF59E0B)) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { subPage = ProfileSubPage.StarredMessages },
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text("Sohbet Klasörleri", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text("Sohbetlerinizi özel klasörlerle düzenleyin") },
                        leadingContent = { Icon(Icons.Rounded.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { subPage = ProfileSubPage.Folders },
                    )
                }
            }

            // Categorized Settings Card
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column {
                    ListItem(
                        headlineContent = { Text("Görünüm ve Sohbetler", fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Text("${ShadowThemeMode.fromWire(selfProfile.themeMode).displayLabel} · ${ShadowAccentPalette.fromWire(selfProfile.accentPalette).displayLabel}")
                        },
                        leadingContent = { Icon(Icons.Rounded.Palette, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { subPage = ProfileSubPage.Appearance },
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text("Bildirimler ve Sesler", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text("Önizleme gizliliği ve titreşim") },
                        leadingContent = { Icon(Icons.Rounded.Notifications, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { subPage = ProfileSubPage.Notifications },
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text("Gizlilik ve Güvenlik", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text("Kaybolan mesajlar, uygulama gizleme, kilitleme") },
                        leadingContent = { Icon(Icons.Rounded.Security, contentDescription = null, tint = ext.verifiedGreen) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { subPage = ProfileSubPage.PrivacyAndSecurity },
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text("Veri ve Yedekleme", fontWeight = FontWeight.Medium) },
                        supportingContent = { Text("Çevrimdışı şifreli yedek oluştur ve geri yükle") },
                        leadingContent = { Icon(Icons.Rounded.CloudUpload, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { subPage = ProfileSubPage.StorageAndBackup },
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }

    if (showEditProfileDialog) {
        var name by remember { mutableStateOf(selfProfile.displayName) }
        var bio by remember { mutableStateOf(selfProfile.bio) }
        var handle by remember { mutableStateOf(selfProfile.handle) }
        AlertDialog(
            onDismissRequest = { showEditProfileDialog = false },
            title = { Text("Profili Düzenle", fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("Görünen Ad") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = handle,
                        onValueChange = { handle = it },
                        label = { Text("Kullanıcı Etiketi (Örn. @deniz)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = bio,
                        onValueChange = { bio = it },
                        label = { Text("Hakkımda") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("Müsait", "Meşgul", "Toplantıda").forEach { preset ->
                            FilterChip(selected = bio == preset, onClick = { bio = preset }, label = { Text(preset, fontSize = 11.sp) })
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    onUpdateProfile(name.trim(), bio.trim(), handle.trim(), null, null, null, null, null, null, null, false, null)
                    showEditProfileDialog = false
                }) { Text("Kaydet") }
            },
            dismissButton = {
                TextButton(onClick = { showEditProfileDialog = false }) { Text("İptal") }
            },
        )
    }

    if (showMyQrCard) {
        QrProfileCardDialog(
            title = selfProfile.displayName,
            subtitle = "Arkadaşlarınız bu QR kodu okutarak size güvenle ulaşabilir.",
            payloadUri = inviteUri ?: "shadow://invite/hazirlaniyor",
            onRegenerate = onCreateInvite,
            onDismiss = { showMyQrCard = false },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SubPageScaffold(
    title: String,
    onBack: () -> Unit,
    content: @Composable () -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Geri")
                    }
                },
                title = { Text(title, fontWeight = FontWeight.Bold) },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(innerPadding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            content()
        }
    }
}
