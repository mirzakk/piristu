package org.shadow.app.ui.profile

import org.shadow.app.ui.trEnNow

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
import androidx.compose.runtime.collectAsState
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiChatFolder
import org.shadow.app.bridge.UiContact
import org.shadow.app.bridge.UiInviteBundle
import org.shadow.app.bridge.UiLinkedDevice
import org.shadow.app.bridge.UiRecoveryExport
import org.shadow.app.bridge.UiSelfProfile
import org.shadow.app.bridge.UiStarredMessage
import org.shadow.app.bridge.UiStorageStats
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.ui.camouflage.CamouflagePracticeDialog
import org.shadow.app.ui.camouflage.CamouflageSetupWizardDialog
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
    inviteBundle: UiInviteBundle?,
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
    onEnsureInvite: (forceNew: Boolean) -> Unit,
    onOpenQrScanner: () -> Unit = {},
    onOpenSavedMessages: () -> Unit,
    onOpenConversationById: (String) -> Unit,
    onSaveFolders: (List<UiChatFolder>) -> Unit,
    onUnblockContact: (String) -> Unit,
    onOpenExpertNetworkSettings: () -> Unit,
    onOpenExpertOmegaShield: () -> Unit,
    subPageKey: String? = null,
    onSubPageKeyChange: ((String) -> Unit)? = null,
    onRefreshAppState: () -> Unit = {},
    onLockAppNow: () -> Unit,
    onEmergencyResetConfirmed: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ext = LocalShadowColors.current
    var localSubPage by remember { mutableStateOf(ProfileSubPage.Main) }
    val subPage = subPageKey?.let { key ->
        ProfileSubPage.entries.firstOrNull { it.name == key } ?: ProfileSubPage.Main
    } ?: localSubPage
    fun setSubPage(next: ProfileSubPage) {
        localSubPage = next
        onSubPageKeyChange?.invoke(next.name)
    }
    var showEditProfileDialog by remember { mutableStateOf(false) }
    var showMyQrCard by remember { mutableStateOf(false) }

    BackHandler(enabled = subPage != ProfileSubPage.Main) {
        setSubPage(ProfileSubPage.Main)
    }

    val avatarBitmap = remember(selfAvatarBytes) {
        selfAvatarBytes?.let { runCatching { BitmapFactory.decodeByteArray(it, 0, it.size) }.getOrNull() }
    }
    val avatarPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val raw = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use {
                            readBoundedProfileStream(it, 16 * 1024 * 1024)
                        }
                    }.getOrNull()
                }
                if (raw == null) {
                    android.widget.Toast.makeText(
                        context,
                        trEnNow("Profil görseli çok büyük (maks. 16 MB)", "Profile image is too large (max 16 MB)"),
                        android.widget.Toast.LENGTH_SHORT
                    ).show()
                } else if (raw.isNotEmpty()) {
                    val clean = org.shadow.app.service.IsolatedCdrService.sanitizeInIsolatedSandbox(context, raw, "avatar.png")
                    raw.fill(0)
                    if (clean != null && clean.isNotEmpty()) {
                        onUpdateProfile(null, null, null, clean, null, null, null, null, null, null, false, null)
                    } else {
                        android.widget.Toast.makeText(context, trEnNow("Profil görseli CDR güvenlik taramasından geçemedi", "Profile image failed isolated CDR security check"), android.widget.Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    when (subPage) {
        ProfileSubPage.StarredMessages -> {
            SubPageScaffold(title = trEnNow("Yıldızlı Mesajlar", "Starred Messages"), onBack = { setSubPage(ProfileSubPage.Main) }) {
                if (starredMessages.isEmpty()) {
                    Text(
                        text = trEnNow("Önemli mesajlara uzun basıp Yıldızla diyerek burada toplayabilirsiniz.", "Long-press important messages and tap Star to collect them here."),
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
                                Text(item.message.text.ifBlank { item.message.filename ?: trEnNow("Medya", "Media") })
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

            SubPageScaffold(title = trEnNow("Sohbet Klasörleri", "Chat Folders"), onBack = { setSubPage(ProfileSubPage.Main) }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(trEnNow("Yeni Klasör Ekle", "Add New Folder"), fontWeight = FontWeight.Bold)
                        OutlinedTextField(
                            value = newFolderName,
                            onValueChange = { newFolderName = it },
                            label = { Text(trEnNow("Klasör Adı (Örn. İş, Aile)", "Folder Name (e.g., Work, Family)")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(selected = includeDms, onClick = { includeDms = !includeDms }, label = { Text(trEnNow("Kişiler", "Contacts")) })
                            FilterChip(selected = includeGroups, onClick = { includeGroups = !includeGroups }, label = { Text(trEnNow("Gruplar", "Groups")) })
                            FilterChip(selected = unreadOnly, onClick = { unreadOnly = !unreadOnly }, label = { Text(trEnNow("Okunmamış", "Unread")) })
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
                        ) { Text(trEnNow("Klasörü Kaydet", "Save Folder")) }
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
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = trEnNow("Sil", "Delete"), tint = ext.dangerRed)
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
            SubPageScaffold(title = trEnNow("Görünüm ve Sohbetler", "Appearance & Chats"), onBack = { setSubPage(ProfileSubPage.Main) }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(trEnNow("Tema Seçimi", "Theme"), fontWeight = FontWeight.Bold)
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
                        Text(trEnNow("Sohbet Balonu ve Vurgu Rengi", "Chat Bubble & Accent Color"), fontWeight = FontWeight.Bold)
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
            SubPageScaffold(title = trEnNow("Bildirimler ve Sesler", "Notifications & Sounds"), onBack = { setSubPage(ProfileSubPage.Main) }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column {
                        ListItem(
                            headlineContent = { Text(trEnNow("Sıfır-Sızıntılı Nötr Bildirimler (Daima Aktif)", "Zero-Leak Neutral Notifications (Always Active)")) },
                            supportingContent = { Text(trEnNow("Bildirimlerde asla gönderen adı veya mesaj önizlemesi gösterilmez — kilit ekranı ve Android bildirim geçmişi daima nötr kalır", "Sender names and message previews are never emitted — lock screen and Android notification history stay strictly neutral")) },
                            trailingContent = {
                                Icon(Icons.Rounded.Security, contentDescription = null, tint = ext.verifiedGreen)
                            },
                        )
                        HorizontalDivider()
                        ListItem(
                            headlineContent = { Text(trEnNow("Arama Zil Sesi ve Titreşim", "Call Ringtone & Vibration")) },
                            trailingContent = {
                                Switch(
                                    checked = selfProfile.callVibrationEnabled,
                                    onCheckedChange = { onUpdateBehaviorPrefs(null, it, null) },
                                )
                            },
                            modifier = Modifier.clickable {
                                onUpdateBehaviorPrefs(null, !selfProfile.callVibrationEnabled, null)
                            },
                        )
                    }
                }
            }
            return
        }

        ProfileSubPage.PrivacyAndSecurity -> {
            var confirmResetDialog by remember { mutableStateOf(false) }
            var camoWizardTarget by remember { mutableStateOf<CamouflageMode?>(null) }
            var camoPracticeMode by remember { mutableStateOf<CamouflageMode?>(null) }
            var camoStatusMsg by remember { mutableStateOf<String?>(null) }
            var activeCamoMode by remember(selfProfile.camouflageLauncherMode) {
                mutableStateOf(CamouflageMode.fromCode(selfProfile.camouflageLauncherMode))
            }
            var hardKillEnabled by remember { mutableStateOf(VaultSessionManager.isHardKillOnLockEnabled(context)) }
            var lockDuringCalls by remember { mutableStateOf(VaultSessionManager.isLockOnScreenOffDuringCallsEnabled(context)) }
            var strictTamperEnabled by remember { mutableStateOf(DeviceSecurityShield.isStrictTamperEnforcementEnabled(context)) }
            var authBoundPepperEnabled by remember { mutableStateOf(org.shadow.app.security.HardwareKeystore.isAuthBoundPepperEnabled(context)) }
            var authBioStatusMsg by remember { mutableStateOf<String?>(null) }
            val osProfileReport = remember { org.shadow.app.security.PrivateSpaceShield.inspect(context) }
            SubPageScaffold(title = trEnNow("Gizlilik ve Güvenlik", "Privacy & Security"), onBack = { setSubPage(ProfileSubPage.Main) }) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(trEnNow("Varsayılan Kaybolan Mesaj Süresi", "Default Disappearing Message Timer"), fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(null to trEnNow("Kapalı", "Off"), 86_400L to trEnNow("24 Saat", "24 Hours"), 604_800L to trEnNow("7 Gün", "7 Days"), 7_776_000L to trEnNow("90 Gün", "90 Days")).forEach { (secs, label) ->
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
                        Text(trEnNow("Otomatik Kilitlenme Süresi", "Auto-Lock Timeout"), fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(
                                0L to trEnNow("Arka Planda", "On BG"),
                                60L to trEnNow("1 dk", "1m"),
                                300L to trEnNow("5 dk", "5m"),
                                900L to trEnNow("15 dk", "15m"),
                            ).forEach { (secs, label) ->
                                FilterChip(
                                    selected = selfProfile.autoLockTimeoutSecs == secs,
                                    onClick = { onUpdateBehaviorPrefs(null, null, secs) },
                                    label = { Text(label) },
                                )
                            }
                        }

                        HorizontalDivider()
                        Text(trEn("Ölü-Adam Otomatik İmha Süresi", "Dead-Man Auto-Wipe Inactivity TTL"), fontWeight = FontWeight.Bold)
                        var selectedDeadman by remember(selfProfile.deadmanInactivityTtlSecs) { mutableStateOf<Long?>(selfProfile.deadmanInactivityTtlSecs) }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(
                                null to trEn("Kapalı", "Off"),
                                604_800L to trEn("7g", "7d"),
                                2_592_000L to trEn("30g", "30d"),
                                7_776_000L to trEn("90g", "90d"),
                            ).forEach { (secs, label) ->
                                FilterChip(
                                    selected = selectedDeadman == secs,
                                    onClick = {
                                        selectedDeadman = secs
                                        scope.launch {
                                            withContext(ShadowDispatchers.CryptoIo) {
                                                ShadowCoreBridge.setDeadmanInactivityTtl(secs)
                                            }
                                            onRefreshAppState()
                                        }
                                    },
                                    label = { Text(label) },
                                )
                            }
                        }

                        HorizontalDivider()
                        var usbTrapPolicy by remember(selfProfile.usbWipeWhenLocked) {
                            mutableStateOf(
                                if (selfProfile.usbWipeWhenLocked && DeviceSecurityShield.getUsbTrapPolicy(context) == org.shadow.app.security.UsbTrapPolicy.LOCK_ONLY) {
                                    org.shadow.app.security.UsbTrapPolicy.GRACE_10S_WIPE
                                } else {
                                    DeviceSecurityShield.getUsbTrapPolicy(context)
                                }
                            )
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(trEn("USB Veri Kablosu Kilit Tuzağı (Sıfır Otomatik Beyaz Liste)", "USB Data Cable Lock Trap (Zero Auto-Whitelist)"), fontWeight = FontWeight.Medium)
                            Text(
                                trEn(
                                    "BadUSB/Cellebrite korumalı: salt şarjı yoksayar, taklit klavye/depolama/ADB arayüzlerini anında reddeder, FIDO2'ye yalnızca 10 sn kriptografik doğrulama izni verir",
                                    "BadUSB/Cellebrite hardened: ignores wall charging, rejects spoofed HID keyboard/storage/ADB, allows enrolled FIDO2 only inside a 10s CTAP2 window"
                                ),
                                fontSize = 12.sp,
                                color = ext.mutedText,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    org.shadow.app.security.UsbTrapPolicy.LOCK_ONLY to trEn("Kilitle", "Lock"),
                                    org.shadow.app.security.UsbTrapPolicy.GRACE_10S_WIPE to trEn("10 sn + İmha", "10s + Wipe"),
                                    org.shadow.app.security.UsbTrapPolicy.INSTANT_FORENSIC_WIPE to trEn("0 sn Anında", "0s Instant"),
                                ).forEach { (pol, label) ->
                                    FilterChip(
                                        selected = usbTrapPolicy == pol,
                                        onClick = {
                                            usbTrapPolicy = pol
                                            DeviceSecurityShield.setUsbTrapPolicy(context, pol)
                                            scope.launch {
                                                withContext(ShadowDispatchers.CryptoIo) {
                                                    ShadowCoreBridge.setUsbWipeWhenLocked(pol != org.shadow.app.security.UsbTrapPolicy.LOCK_ONLY)
                                                }
                                                onRefreshAppState()
                                            }
                                        },
                                        label = { Text(label, fontSize = 11.sp) },
                                    )
                                }
                            }
                        }

                        HorizontalDivider()
                        var snatchSensitivity by remember { mutableStateOf(DeviceSecurityShield.getSnatchSensitivity(context)) }
                        var showSnatchCalib by remember { mutableStateOf(false) }
                        val snatchHasGyro = remember { DeviceSecurityShield.hasHardwareGyroscope(context) }
                        val snatchLive by DeviceSecurityShield.snatchTelemetry.collectAsState()
                        androidx.compose.runtime.DisposableEffect(showSnatchCalib) {
                            DeviceSecurityShield.setSnatchCalibrationMode(context, showSnatchCalib)
                            onDispose {
                                if (showSnatchCalib) DeviceSecurityShield.setSnatchCalibrationMode(context, false)
                            }
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(trEn("Kapkaç Koruması v2 (3 Aşamalı Biyomekanik)", "Anti-Snatch v2 (3-Stage Biomechanical)"), fontWeight = FontWeight.Medium)
                            Text(
                                trEn(
                                    "Düşürme (serbest düşüş+durma), elde sallama ve otobüs sarsıntısını eler; yalnızca gerçek bükülme+koşu/koparma hareketinde kilitler (${if (snatchHasGyro) "Jiroskop+İvmeölçer 50 Hz" else "Jiroskopsuz Filtre"})",
                                    "Rejects drops (free-fall+still), hand shakes & bus bumps; locks only on real twist+flee/wrench (${if (snatchHasGyro) "Gyro+Accel 50 Hz" else "Gyroless Filter"})"
                                ),
                                fontSize = 12.sp,
                                color = ext.mutedText,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    org.shadow.app.security.SnatchSensitivity.OFF to trEn("Kapalı", "Off"),
                                    org.shadow.app.security.SnatchSensitivity.SMART_SNATCH to trEn("Akıllı Kapkaç", "Smart Snatch"),
                                    org.shadow.app.security.SnatchSensitivity.HIGH_SENSITIVITY to trEn("Yüksek", "High"),
                                ).forEach { (mode, label) ->
                                    FilterChip(
                                        selected = snatchSensitivity == mode,
                                        onClick = {
                                            snatchSensitivity = mode
                                            DeviceSecurityShield.setSnatchSensitivity(context, mode)
                                        },
                                        label = { Text(label, fontSize = 11.sp) },
                                    )
                                }
                            }
                            OutlinedButton(
                                onClick = { showSnatchCalib = !showSnatchCalib },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    if (showSnatchCalib) trEn("Canlı Sensör Testini Kapat", "Stop Live Sensor Calibration")
                                    else trEn("Salla / Düşür / Kapkaç Canlı Sensör Testi", "Live Sensor Test (Shake / Drop / Snatch)"),
                                    fontSize = 12.sp,
                                )
                            }
                            if (showSnatchCalib) {
                                Surface(
                                    color = MaterialTheme.colorScheme.surfaceVariant,
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                        Text(
                                            trEn("Canlı Test Aktif (Kasa kilitlenmez)", "Live Calibration Active (Vault will NOT lock)"),
                                            fontWeight = FontWeight.SemiBold,
                                            fontSize = 12.sp,
                                        )
                                        Text(
                                            "Lin=${"%.1f".format(snatchLive.linearMag)} m/s² · Accel=${"%.1f".format(snatchLive.accelTotalMag)} · Gyro=${"%.1f".format(snatchLive.gyroMag)} rad/s · FreeFall=${snatchLive.freeFallActive}",
                                            fontSize = 11.sp,
                                        )
                                        Text(
                                            "${trEn("Son Sınıflandırma", "Last Verdict")}: ${snatchLive.lastDecision.name} (peak=${"%.1f".format(snatchLive.lastPeakLinear)}, rms=${"%.1f".format(snatchLive.lastPostRms)}, still=${"%.0f".format(snatchLive.lastStillRatio * 100f)}%)",
                                            fontSize = 11.sp,
                                            color = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                }
                            }
                        }

                        HorizontalDivider()
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(trEnNow("Sesli Aramada Varsayılan Ses Gizleyici", "Default Voice Anonymizer on Calls"), fontWeight = FontWeight.Medium)
                                Text(trEnNow("Ses tonunuzu karşı tarafa yumuşak biçimde değiştirerek iletir", "Applies McAdams formant warping and Anti-ENF scrubbing to outgoing voice"), fontSize = 12.sp, color = ext.mutedText)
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
                                Text(trEnNow("Varsayılan Dahili Sıfır-Log Klavye", "Default In-App Zero-Log Keyboard"), fontWeight = FontWeight.Medium)
                                Text(trEnNow("Gboard/sistem klavyesi yerine sohbetlerde gizli klavyeyi açar", "Opens the built-in zero-log keyboard instead of system keyboards in chats"), fontSize = 12.sp, color = ext.mutedText)
                            }
                            Switch(
                                checked = secKbDefault,
                                onCheckedChange = { enabled ->
                                    secKbDefault = enabled
                                    scope.launch {
                                        withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.updateSelfProfile(useSecureKeyboardDefault = enabled)
                                        }
                                        onRefreshAppState()
                                    }
                                },
                            )
                        }

                        HorizontalDivider()
                        // Phase 2: StrongBox Auth-Bound Biometric Hardware Pepper (API 28-36, Zero GMS)
                        var pendingRecoveryCodeToConfirm by remember { mutableStateOf<String?>(null) }
                        if (pendingRecoveryCodeToConfirm != null) {
                            val code = pendingRecoveryCodeToConfirm!!
                            AlertDialog(
                                onDismissRequest = { pendingRecoveryCodeToConfirm = null },
                                title = { Text(trEnNow("130-Bit Donanım Kurtarma Kodunu Kaydedin", "Save Your 130-Bit Hardware Recovery Code"), fontWeight = FontWeight.Bold) },
                                text = {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Text(
                                            trEnNow(
                                                "StrongBox biyometrik kilidi açıldığında arka plan casus yazılımlarını engellemek için eski biyometrisiz donanım anahtarı kalıcı olarak silinir. İleride yeni parmak izi/yüz eklerseniz kasanızı sıfır veri kaybıyla açmak için bu kodu kağıda yazın:",
                                                "Enabling StrongBox biometric pepper permanently shreds the legacy non-biometric pepper to block silent spyware. Write down this code on paper so adding a new fingerprint later recovers your vault with zero data loss:"
                                            ),
                                            style = MaterialTheme.typography.bodySmall,
                                        )
                                        Surface(
                                            color = MaterialTheme.colorScheme.surfaceVariant,
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(
                                                text = code,
                                                modifier = Modifier.padding(12.dp),
                                                fontWeight = FontWeight.Bold,
                                                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                            )
                                        }
                                    }
                                },
                                confirmButton = {
                                    Button(
                                        onClick = {
                                            val codeChars = code.toCharArray()
                                            pendingRecoveryCodeToConfirm = null
                                            val act = context as? android.app.Activity
                                            val cipher = org.shadow.app.security.HardwareKeystore.prepareAuthBoundEncryptCipher()
                                            if (act == null || cipher == null) {
                                                codeChars.fill('\u0000')
                                                authBioStatusMsg = trEnNow("Cihazda biyometrik kilit kayıtlı değil veya desteklenmiyor.", "No enrolled biometric hardware available on this device.")
                                            } else {
                                                org.shadow.app.security.HardwareKeystore.authenticateWithStrongBoxBiometric(
                                                    activity = act,
                                                    title = trEnNow("StrongBox Donanım Bağlama", "Bind StrongBox Biometric Key"),
                                                    subtitle = trEnNow("Kasa donanım anahtarını biyometrinize bağlayın", "Seal device pepper under hardware biometric auth"),
                                                    cancelLabel = trEnNow("İptal", "Cancel"),
                                                    cipher = cipher,
                                                    onAuthenticated = { authed ->
                                                        val ok = org.shadow.app.security.HardwareKeystore.sealExistingPepperUnderAuthCipher(context, authed, codeChars)
                                                        codeChars.fill('\u0000')
                                                        authBoundPepperEnabled = ok
                                                        authBioStatusMsg = if (ok) trEnNow("✓ StrongBox biyometrik kilit + Kurtarma Yedeği etkin (eski anahtar 3-pass silindi)!", "✓ StrongBox biometric lock + Recovery Backup active (legacy pepper 3-pass shredded)!")
                                                        else trEnNow("StrongBox anahtar mühürleme başarısız.", "Failed to seal StrongBox biometric key.")
                                                    },
                                                    onError = { err ->
                                                        codeChars.fill('\u0000')
                                                        authBioStatusMsg = err
                                                    },
                                                )
                                            }
                                        }
                                    ) {
                                        Text(trEnNow("Kaydettim — Biyometriye Bağla", "Saved — Bind Biometrics"))
                                    }
                                },
                                dismissButton = {
                                    TextButton(onClick = { pendingRecoveryCodeToConfirm = null }) {
                                        Text(trEnNow("İptal", "Cancel"))
                                    }
                                },
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(trEnNow("StrongBox Biyometrik Donanım Kilidi", "StrongBox Biometric Hardware Pepper"), fontWeight = FontWeight.Medium)
                                Text(
                                    trEnNow(
                                        "Her kilit açışta StrongBox/TEE canlı parmak izi/yüz onayı ister; 130-bit kurtarma koduyla biyometri değişiminde sıfır veri kaybı sağlar",
                                        "Requires live StrongBox/TEE biometric HAT on every unlock with 130-bit recovery code protection against biometric re-enrollment"
                                    ),
                                    fontSize = 12.sp,
                                    color = ext.mutedText,
                                )
                            }
                            Switch(
                                checked = authBoundPepperEnabled,
                                onCheckedChange = { enable ->
                                    if (!enable) {
                                        val act = context as? android.app.Activity
                                        val decCipher = org.shadow.app.security.HardwareKeystore.prepareAuthBoundDecryptCipher(context)
                                        if (act != null && decCipher != null) {
                                            org.shadow.app.security.HardwareKeystore.authenticateWithStrongBoxBiometric(
                                                activity = act,
                                                title = trEnNow("Biyometrik Kilidi Kaldır", "Disable Biometric Pepper"),
                                                subtitle = trEnNow("Standart donanım anahtarına dönmek için doğrulayın", "Verify to restore standard hardware wrapping"),
                                                cancelLabel = trEnNow("İptal", "Cancel"),
                                                cipher = decCipher,
                                                onAuthenticated = { authedDec ->
                                                    val raw = org.shadow.app.security.HardwareKeystore.openPepperWithAuthCipher(context, authedDec)
                                                    try {
                                                        org.shadow.app.security.HardwareKeystore.disableAuthBoundPepper(context, raw)
                                                    } finally {
                                                        raw?.fill(0)
                                                    }
                                                    authBoundPepperEnabled = false
                                                    authBioStatusMsg = trEnNow("Standart donanım anahtarına güvenle dönüldü.", "Safely reverted to standard hardware wrapping.")
                                                },
                                                onError = { err -> authBioStatusMsg = err },
                                            )
                                        } else {
                                            org.shadow.app.security.HardwareKeystore.disableAuthBoundPepper(context)
                                            authBoundPepperEnabled = false
                                            authBioStatusMsg = trEnNow("StrongBox biyometrik kilit kapatıldı.", "StrongBox biometric pepper disabled.")
                                        }
                                    } else {
                                        pendingRecoveryCodeToConfirm = org.shadow.app.security.HardwareKeystore.generateHardwareRecoveryCode()
                                    }
                                },
                            )
                        }
                        authBioStatusMsg?.let { msg ->
                            Text(msg, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                        }

                        HorizontalDivider()
                        // Phase 4: Zero-Residue Hard-Kill Lock (ART Heap + GPU Buffer Kernel Reclamation)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(trEnNow("Kilitte Süreci Sonlandır (ART Heap Temizliği)", "Hard-Kill Lock (ART Heap Zero-Residue)"), fontWeight = FontWeight.Medium)
                                Text(
                                    trEnNow(
                                        "Uygulama kilitlendiğinde/arka plana geçince tüm süreci çekirdekten öldürerek RAM'deki Java String ve GPU kalıntılarını sıfırlar",
                                        "Terminates process on lock/background so the Linux kernel immediately reclaims & zeroes all ART heap Strings and GPU buffers"
                                    ),
                                    fontSize = 12.sp,
                                    color = ext.mutedText,
                                )
                            }
                            Switch(
                                checked = hardKillEnabled,
                                onCheckedChange = { enabled ->
                                    hardKillEnabled = enabled
                                    VaultSessionManager.setHardKillOnLockEnabled(context, enabled)
                                },
                            )
                        }

                        HorizontalDivider()
                        // Phase 4: Lock on Screen-Off During Calls + Continuous 15s Anti-Tamper Hard-Kill
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(trEnNow("Aramada Ekran Kapanınca da Kilitle", "Lock on Screen-Off Even During Calls"), fontWeight = FontWeight.Medium)
                                Text(trEnNow("Aktif sesli aramada ekran kapandığında kasayı kilitler", "Locks vault on screen-off even if a voice call is active"), fontSize = 12.sp, color = ext.mutedText)
                            }
                            Switch(
                                checked = lockDuringCalls,
                                onCheckedChange = { enabled ->
                                    lockDuringCalls = enabled
                                    VaultSessionManager.setLockOnScreenOffDuringCallsEnabled(context, enabled)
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
                                Text(trEnNow("Sürekli Müdahale Koruması (15sn Hard-Kill)", "Strict Continuous Tamper Hard-Kill (15s)"), fontWeight = FontWeight.Medium)
                                Text(trEnNow("Kasa açıkken Frida/TracerPid/ELF müdahalesi algılanırsa süreci anında imha ederek kilitler", "Instantly hard-kills process if Frida/TracerPid/ELF tamper is detected while unlocked"), fontSize = 12.sp, color = ext.mutedText)
                            }
                            Switch(
                                checked = strictTamperEnabled,
                                onCheckedChange = { enabled ->
                                    strictTamperEnabled = enabled
                                    DeviceSecurityShield.setStrictTamperEnforcementEnabled(context, enabled)
                                },
                            )
                        }

                        HorizontalDivider()
                        // Phase 5: OS Profile Hardware Isolation (Android 15-16 Private Space / Android 9-14 Work Profile)
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(trEnNow("İşletim Sistemi Profil İzolasyonu", "OS Hardware Profile Isolation"), fontWeight = FontWeight.Medium)
                            Text(
                                text = "${osProfileReport.label} · ${osProfileReport.guidance}",
                                fontSize = 12.sp,
                                color = if (osProfileReport.isHardwareProfileIsolated) ext.verifiedGreen else ext.mutedText,
                            )
                            OutlinedButton(
                                onClick = { org.shadow.app.security.PrivateSpaceShield.openProfileIsolationSettings(context) },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    if (osProfileReport.supportsPrivateSpace) trEnNow("Android Özel Alan (Private Space) Ayarlarını Aç", "Open Android Private Space Settings")
                                    else trEnNow("Android Profil / Güvenlik Ayarlarını Aç", "Open Android Profile / Security Settings"),
                                    fontSize = 12.sp,
                                )
                            }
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
                                Text(trEnNow("Şifresiz /Downloads Dışa Aktarım Kilidi", "Unencrypted /Downloads Export Lock"), fontWeight = FontWeight.Medium)
                                Text(
                                    if (!allowExport) trEnNow("KİLİTLİ: Fotoğraf/dosyalar yalnızca uygulama içi RAM görüntüleyicide açılır", "LOCKED: Media opens strictly in the in-app RAM viewer")
                                    else trEnNow("AÇIK: Dosyalar /Downloads klasörüne şifresiz kaydedilebilir (Adli Risk!)", "UNLOCKED: Files can be saved unencrypted to /Downloads (Forensic Risk!)"),
                                    fontSize = 12.sp,
                                    color = if (!allowExport) MaterialTheme.colorScheme.primary else ext.dangerRed,
                                )
                            }
                            Switch(
                                checked = !allowExport,
                                onCheckedChange = { locked ->
                                    allowExport = !locked
                                    scope.launch {
                                        withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.updateSelfProfile(allowPlaintextMediaExport = !locked)
                                        }
                                        onRefreshAppState()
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
                            Text(trEnNow("Sesli Mesaj Kodeği (Örtü-İçi Görünmez Ses)", "Voice Vocoder (In-Cover Ultra-Low-Bitrate)"), fontWeight = FontWeight.Medium)
                            Text(trEnNow("Codec2 700C: 25+ sn ses tek bir 4096B örtü hücresine sığar (0 trafik artışı)", "SHC2 700 bps: 40+ sec speech fits inside one 4096 B cover cell (0 traffic burst)"), fontSize = 11.sp, color = ext.mutedText)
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
                                            scope.launch {
                                                withContext(ShadowDispatchers.CryptoIo) {
                                                    ShadowCoreBridge.updateSelfProfile(voiceCodecMode = id)
                                                }
                                                onRefreshAppState()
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
                                text = trEnNow("⏳ Dead-Man Otomatik İmha Aktif: ${if (days > 0) "${days} gün" else "${hours} saat"} giriş yapılmazsa kasa kendini kalıcı imha eder.", "⏳ Dead-Man Auto-Wipe Active: vault permanently shreds itself after ${if (days > 0) "${days} days" else "${hours} hours"} of inactivity."),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    }
                }

                // App Launcher Camouflage (3-Step Verified Interactive Enrollment — ZERO accidental lockout!)
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Rounded.VisibilityOff, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            Text(trEnNow("Uygulama İkonunu Gizle", "App Icon Camouflage"), fontWeight = FontWeight.Bold)
                        }
                        Text(
                            text = trEnNow(
                                "Hesap Makinesi veya Notlar seçtiğinizde hemen yönlendirilmezsiniz; önce 3 aşamalı etkileşimli doğrulama ile gizli açılış anahtarınızı belirlersiniz.",
                                "Selecting Calculator or Notes never traps you immediately — a 3-step interactive verification wizard guides you to enroll and confirm your secret unlock key first.",
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf(
                                Triple("SHADOW", org.shadow.app.security.StealthStorageConfig.brandName(), CamouflageMode.SHADOW),
                                Triple("CALCULATOR", trEnNow("Hesap Makinesi", "Calculator"), CamouflageMode.CALCULATOR),
                                Triple("NOTES", trEnNow("Notlar", "Notes"), CamouflageMode.NOTES),
                            ).forEach { (key, label, mode) ->
                                FilterChip(
                                    selected = activeCamoMode == mode,
                                    onClick = {
                                        if (mode == CamouflageMode.SHADOW) {
                                            activeCamoMode = CamouflageMode.SHADOW
                                            AppCamouflageManager.applyCamouflage(context, CamouflageMode.SHADOW)
                                            onUpdateProfile(null, null, null, null, null, null, null, null, key, null, false, null)
                                            camoStatusMsg = trEnNow("✓ ${org.shadow.app.security.StealthStorageConfig.brandName()} normal görünümüne dönüldü.", "✓ Restored normal ${org.shadow.app.security.StealthStorageConfig.brandName()} launcher appearance.")
                                        } else {
                                            camoWizardTarget = mode
                                        }
                                    },
                                    label = { Text(label) },
                                )
                            }
                        }
                        if (activeCamoMode != CamouflageMode.SHADOW) {
                            Text(
                                text = if (activeCamoMode == CamouflageMode.CALCULATOR) {
                                    trEnNow(
                                        "✓ Aktif: Hesap Makinesi kamuflajı (gizli işlem donanım kasasıyla şifreli)",
                                        "✓ Active: Calculator camouflage (secret operation sealed in HardwareKeystore)",
                                    )
                                } else {
                                    trEnNow(
                                        "✓ Aktif: Not Defteri kamuflajı (gizli başlık + içerik donanım kasasıyla şifreli)",
                                        "✓ Active: Notes camouflage (secret Title + Content sealed in HardwareKeystore)",
                                    )
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = ext.verifiedGreen,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(
                                    onClick = { camoWizardTarget = activeCamoMode },
                                    modifier = Modifier.weight(1f),
                                ) { Text(trEnNow("Anahtarı Değiştir (3×)", "Change Key (3×)"), fontSize = 11.sp) }
                                OutlinedButton(
                                    onClick = { camoPracticeMode = activeCamoMode },
                                    modifier = Modifier.weight(1f),
                                ) { Text(trEnNow("Canlı Test Et", "Practice Unlock"), fontSize = 11.sp) }
                            }
                        }
                        camoStatusMsg?.let { msg ->
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.bodySmall,
                                color = ext.verifiedGreen,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }

                camoWizardTarget?.let { target ->
                    CamouflageSetupWizardDialog(
                        targetMode = target,
                        onDismiss = { camoWizardTarget = null },
                        onCompleteCalculator = { calcSeq, lockNow ->
                            camoWizardTarget = null
                            activeCamoMode = CamouflageMode.CALCULATOR
                            AppCamouflageManager.saveCalcTrigger(context, calcSeq)
                            val existingNotes = AppCamouflageManager.getNotesTrigger(context)
                            scope.launch {
                                withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.setCamouflageTriggers(calcSeq, existingNotes)
                                    ShadowCoreBridge.updateSelfProfile(camouflageMode = CamouflageMode.CALCULATOR.name)
                                }
                                AppCamouflageManager.applyCamouflage(context, CamouflageMode.CALCULATOR)
                                camoStatusMsg = trEnNow(
                                    "✓ Hesap Makinesi kamuflajı 3× doğrulama ile etkinleştirildi!",
                                    "✓ Calculator camouflage enabled after 3× verification!",
                                )
                                if (lockNow) {
                                    onLockAppNow()
                                } else {
                                    onRefreshAppState()
                                }
                            }
                        },
                        onCompleteNotes = { notesKey, lockNow ->
                            camoWizardTarget = null
                            activeCamoMode = CamouflageMode.NOTES
                            AppCamouflageManager.saveNotesTrigger(context, notesKey.title, notesKey.body)
                            val encodedNotes = AppCamouflageManager.encodeNotesKey(notesKey.title, notesKey.body)
                            val existingCalc = AppCamouflageManager.getCalcTrigger(context)
                            scope.launch {
                                withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.setCamouflageTriggers(existingCalc, encodedNotes)
                                    ShadowCoreBridge.updateSelfProfile(camouflageMode = CamouflageMode.NOTES.name)
                                }
                                AppCamouflageManager.applyCamouflage(context, CamouflageMode.NOTES)
                                camoStatusMsg = trEnNow(
                                    "✓ Not Defteri kamuflajı (Başlık + İçerik) 3× doğrulama ile etkinleştirildi!",
                                    "✓ Notes camouflage (Title + Content) enabled after 3× verification!",
                                )
                                if (lockNow) {
                                    onLockAppNow()
                                } else {
                                    onRefreshAppState()
                                }
                            }
                        },
                    )
                }

                camoPracticeMode?.let { pMode ->
                    CamouflagePracticeDialog(
                        mode = pMode,
                        onDismiss = { camoPracticeMode = null },
                        onSuccess = {
                            camoPracticeMode = null
                            camoStatusMsg = trEnNow(
                                "✓ Test başarılı! Gerçek kilit ekranında aynı girişle ${org.shadow.app.security.StealthStorageConfig.brandName()} açılacaktır.",
                                "✓ Practice passed! The same input will unlock ${org.shadow.app.security.StealthStorageConfig.brandName()} from the real decoy screen.",
                            )
                        },
                    )
                }

                // Blocked Contacts
                if (blockedContacts.isNotEmpty()) {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(trEnNow("Engellenen Kişiler (${blockedContacts.size})", "Blocked Contacts (${blockedContacts.size})"), fontWeight = FontWeight.Bold)
                            blockedContacts.forEach { bc ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(bc.displayName)
                                    TextButton(onClick = { onUnblockContact(bc.idHex) }) { Text(trEnNow("Engeli Kaldır", "Unblock")) }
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
                            headlineContent = { Text(trEnNow("Gelişmiş Güvenlik Görünümü (Uzman Modu)", "Advanced Security View (Expert Mode)"), fontWeight = FontWeight.Medium) },
                            supportingContent = { Text(trEnNow("İsteğe bağlı teknik ağ rotası ve hava-boşluğu (Air-Gap) araçlarını gösterir", "Reveals technical network routing, mixnet cluster, and Air-Gap QR tools")) },
                            leadingContent = { Icon(Icons.Rounded.Tune, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                            trailingContent = {
                                Switch(
                                    checked = selfProfile.expertModeEnabled,
                                    onCheckedChange = {
                                        onUpdateProfile(null, null, null, null, null, null, null, it, null, null, false, null)
                                    },
                                )
                            },
                            modifier = Modifier.clickable {
                                onUpdateProfile(null, null, null, null, null, null, null, !selfProfile.expertModeEnabled, null, null, false, null)
                            },
                        )
                        if (selfProfile.expertModeEnabled) {
                            HorizontalDivider()
                            ListItem(
                                headlineContent = { Text(trEnNow("Ağ Rotası & Bağlantı Detayları", "Network Route & Cluster Settings")) },
                                trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                                modifier = Modifier.clickable(onClick = onOpenExpertNetworkSettings),
                            )
                            HorizontalDivider()
                            ListItem(
                                headlineContent = { Text(trEnNow("${org.shadow.app.security.StealthStorageConfig.brandName()} Kalkan & Air-Gap QR Araçları", "${org.shadow.app.security.StealthStorageConfig.brandName()} Shield & Air-Gap QR Tools")) },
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
                    Text(trEnNow("Uygulamayı Şimdi Kilitle", "Lock App Now"))
                }
                TextButton(
                    onClick = { confirmResetDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(trEnNow("Cihazdaki Tüm Verileri Kalıcı Olarak Sıfırla", "Permanently Wipe All Device Data"), color = ext.dangerRed)
                }
            }

            if (confirmResetDialog) {
                AlertDialog(
                    onDismissRequest = { confirmResetDialog = false },
                    title = { Text(trEnNow("Tüm Verileri Sıfırla?", "Wipe All Device Data?"), fontWeight = FontWeight.Bold) },
                    text = {
                        Text(trEnNow("Bu işlem geri alınamaz. Cihazdaki tüm sohbetler, kişiler ve dosyalar kalıcı olarak silinecektir.", "This cannot be undone. All chats, contacts, keys, and files on this device will be permanently destroyed."))
                    },
                    confirmButton = {
                        Button(
                            onClick = {
                                confirmResetDialog = false
                                onEmergencyResetConfirmed()
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = ext.dangerRed),
                        ) { Text(trEnNow("Evet, Kalıcı Sıfırla", "Yes, Wipe Permanently")) }
                    },
                    dismissButton = {
                        TextButton(onClick = { confirmResetDialog = false }) { Text(trEnNow("Vazgeç", "Cancel")) }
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
            var lastLinkedSyncKey by remember { mutableStateOf<Pair<String, String>?>(null) }
            var recoveryExport by remember { mutableStateOf<UiRecoveryExport?>(null) }
            var showRecoveryRestoreDialog by remember { mutableStateOf(false) }
            var recoveryBundleToRestore by remember { mutableStateOf<String?>(null) }
            var recoveryShare1 by remember { mutableStateOf("") }
            var recoveryShare2 by remember { mutableStateOf("") }
            var lastSyncDeltaB64 by remember { mutableStateOf<String?>(null) }
            var applyDeltaDevId by remember { mutableStateOf("") }
            var applyDeltaSyncKey by remember { mutableStateOf("") }
            var applyDeltaB64 by remember { mutableStateOf("") }
            var tufVerifierB64 by remember { mutableStateOf("") }
            var tufReleaseB64 by remember { mutableStateOf("") }
            var tufBtProofB64 by remember { mutableStateOf("") }
            var tufBinaryB64 by remember { mutableStateOf("") }
            var tufStatus by remember { mutableStateOf<String?>(null) }

            androidx.compose.runtime.LaunchedEffect(Unit) {
                linkedDevices = withContext(ShadowDispatchers.CryptoIo) {
                    ShadowCoreBridge.listLinkedDevices()
                }
            }

            val exportRecoveryBundleLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.CreateDocument("application/octet-stream")
            ) { uri ->
                VaultSessionManager.markSystemPickerFinished()
                val bundle = recoveryExport?.bundleB64
                if (uri != null && !bundle.isNullOrBlank()) {
                    scope.launch {
                        val saved = withContext(Dispatchers.IO) {
                            runCatching {
                                val decoded = Base64.decode(bundle, Base64.DEFAULT)
                                try {
                                    context.contentResolver.openOutputStream(uri)?.use { it.write(decoded) } != null
                                } finally {
                                    decoded.fill(0)
                                }
                            }.getOrDefault(false)
                        }
                        statusBanner = if (saved) {
                            trEnNow("✓ .shdw-recovery paketi kaydedildi. En az 2 Shamir payını ayrı yerlerde saklayın.", "✓ .shdw-recovery bundle saved. Store at least 2 Shamir shares separately.")
                        } else {
                            trEnNow("Kurtarma paketi yazılamadı.", "Failed to write recovery bundle.")
                        }
                    }
                }
            }

            val importRecoveryBundleLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.OpenDocument()
            ) { uri ->
                VaultSessionManager.markSystemPickerFinished()
                if (uri != null) {
                    scope.launch {
                        val b64 = withContext(Dispatchers.IO) {
                            runCatching {
                                context.contentResolver.openInputStream(uri)?.use { stream ->
                                    val raw = readBoundedProfileStream(stream, 64 * 1024 * 1024) ?: return@use null
                                    try {
                                        Base64.encodeToString(raw, Base64.NO_WRAP)
                                    } finally {
                                        raw.fill(0)
                                    }
                                }
                            }.getOrNull()
                        }
                        if (!b64.isNullOrBlank()) {
                            recoveryBundleToRestore = b64
                            showRecoveryRestoreDialog = true
                        } else {
                            statusBanner = trEnNow("Kurtarma paketi okunamadı.", "Could not read recovery bundle.")
                        }
                    }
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
                        val resp = withContext(ShadowDispatchers.NetworkSyncIo) {
                            ShadowCoreBridge.exportBackupShdwStreaming(context, uri, passCopy)
                        }
                        statusBanner = if (resp.optString("status") == "ok") {
                            trEnNow("✓ Şifreli yedek 64 KiB akışla kaydedildi (< 2 MB RAM).", "✓ Encrypted backup saved via 64 KiB streaming (< 2 MB RAM).")
                        } else {
                            resp.optString("message", trEnNow("Yedek oluşturulamadı.", "Could not create backup."))
                        }
                    }
                }
            }

            val tufBundlePicker = rememberLauncherForActivityResult(
                ActivityResultContracts.OpenDocument()
            ) { uri ->
                VaultSessionManager.markSystemPickerFinished()
                if (uri != null) {
                    scope.launch {
                        val parsed = withContext(Dispatchers.IO) {
                            runCatching {
                                context.contentResolver.openInputStream(uri)?.use { stream ->
                                    val raw = readBoundedProfileStream(stream, 8 * 1024 * 1024)
                                        ?: throw IllegalArgumentException("TUF bundle exceeds 8 MiB limit")
                                    org.json.JSONObject(String(raw, Charsets.UTF_8))
                                } ?: throw IllegalArgumentException("Empty TUF bundle")
                            }
                        }
                        parsed.onSuccess { json ->
                            val v = json.optString("verifier_b64").trim()
                            val rel = json.optString("release_b64").trim()
                            val bt = json.optString("bt_proof_b64").trim()
                            val bin = json.optString("binary_b64").trim()
                            if (v.isNotBlank()) tufVerifierB64 = v
                            if (rel.isNotBlank()) tufReleaseB64 = rel
                            if (bt.isNotBlank()) tufBtProofB64 = bt
                            if (bin.isNotBlank()) tufBinaryB64 = bin
                            tufStatus = trEnNow(
                                "TUF paketi yüklendi (${(rel.length + bt.length) / 1024} KB PQ kanıt) — Doğrula'ya dokunun.",
                                "TUF bundle loaded (${(rel.length + bt.length) / 1024} KB PQ proofs) — tap Verify TUF Release."
                            )
                        }.onFailure { ex ->
                            tufStatus = ex.message ?: "TUF bundle parse error"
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
                        val resp = withContext(ShadowDispatchers.NetworkSyncIo) {
                            ShadowCoreBridge.importBackupShdwStreaming(context, uri, passCopy)
                        }
                        statusBanner = if (resp.optString("status") == "ok") {
                            onRefreshAppState()
                            trEnNow("✓ Yedek 64 KiB akışla geri yüklendi ve oturum yenileme (Resync) başlatıldı.", "✓ Backup restored via 64 KiB stream & automatic Ratchet Resync initiated.")
                        } else {
                            resp.optString("message", trEnNow("Parola hatalı veya dosya bozuk.", "Incorrect passphrase or corrupted backup file."))
                        }
                    }
                }
            }

            SubPageScaffold(title = trEnNow("Veri, Yedekleme & Cihaz Taşıma", "Data, Backup & Device Migration"), onBack = { setSubPage(ProfileSubPage.Main) }) {
                if (statusBanner != null) {
                    Surface(
                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = statusBanner!!,
                            color = MaterialTheme.colorScheme.primary,
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                }
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(trEnNow("Cihaz İçi Depolama Özeti", "On-Device Storage Summary"), fontWeight = FontWeight.Bold)
                        Text(
                            text = trEnNow(
                                "${storageStats.conversationCount} sohbet · ${storageStats.messageCount} mesaj · ${storageStats.mediaItemCount} medya (${formatReadableBytes(storageStats.totalMediaBytes)}) · ${storageStats.activeStoryCount} aktif durum",
                                "${storageStats.conversationCount} chats · ${storageStats.messageCount} messages · ${storageStats.mediaItemCount} media (${formatReadableBytes(storageStats.totalMediaBytes)}) · ${storageStats.activeStoryCount} active stories"
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    val r = withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.purgeExpiredNow()
                                    }
                                    val n = r.optJSONObject("data")?.optInt("shredded_blobs", 0) ?: 0
                                    statusBanner = trEnNow(
                                        "✓ Süresi dolmuş $n veri bloku güvenli şekilde imha edildi.",
                                        "✓ Securely shredded $n expired storage blobs."
                                    )
                                    onRefreshAppState()
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("Süresi Dolmuş Verileri Şimdi İmha Et", "Purge Expired Storage Now"), fontSize = 12.sp) }
                    }
                }

                // Multi-Device Linking Card
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(trEnNow("Bağlı Cihazlar (${linkedDevices.size})", "Linked Devices (${linkedDevices.size})"), fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(
                                value = newDeviceName,
                                onValueChange = { newDeviceName = it },
                                label = { Text(trEnNow("Cihaz adı (Örn. Tablet)", "Device name (e.g., Tablet)")) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            Button(
                                onClick = {
                                    val name = newDeviceName.trim()
                                    if (name.isNotEmpty()) {
                                        newDeviceName = ""
                                        scope.launch {
                                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                                ShadowCoreBridge.linkSecondaryDevice(name)
                                            }
                                            val d = resp.optJSONObject("data")
                                            val devId = d?.optString("device_id_hex").orEmpty()
                                            val syncKey = d?.optString("sync_key_hex").orEmpty()
                                            if (devId.isNotBlank() && syncKey.isNotBlank()) {
                                                lastLinkedSyncKey = devId to syncKey
                                            }
                                            linkedDevices = withContext(ShadowDispatchers.CryptoIo) {
                                                ShadowCoreBridge.listLinkedDevices()
                                            }
                                        }
                                    }
                                }
                            ) { Text(trEnNow("Ekle", "Add")) }
                        }
                        lastLinkedSyncKey?.let { (devId, syncKey) ->
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text(
                                        trEnNow("Yeni Cihaz Eşitleme Anahtarı", "New Device Sync Key"),
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 12.sp,
                                    )
                                    Text("ID: ${devId.take(16)}…", fontSize = 11.sp, color = ext.mutedText)
                                    Text("Key: ${syncKey.take(24)}…", fontSize = 11.sp, color = ext.mutedText)
                                    TextButton(onClick = {
                                        org.shadow.app.security.ClipboardGuard.copySensitive(context, "device_sync_key", "$devId:$syncKey")
                                        statusBanner = trEnNow("Cihaz eşitleme anahtarı panoya kopyalandı (30 sn).", "Device sync key copied to clipboard (30s).")
                                    }) { Text(trEnNow("Tam Anahtarı Kopyala", "Copy Full Sync Key"), fontSize = 11.sp) }
                                }
                            }
                        }
                        linkedDevices.forEach { dev ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text("${dev.deviceName} · Seq #${dev.lastSyncSeq}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                                TextButton(onClick = {
                                    scope.launch {
                                        val r = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.exportMultiDeviceSyncDelta(dev.deviceIdHex)
                                        }
                                        val dB64 = r.optJSONObject("data")?.optString("delta_b64").orEmpty()
                                        if (r.optString("status") == "ok" && dB64.isNotBlank()) {
                                            lastSyncDeltaB64 = dB64
                                            org.shadow.app.security.ClipboardGuard.copySensitive(context, "sync_delta", dB64)
                                            statusBanner = trEnNow("✓ Şifreli eşitleme deltası dışa aktarıldı ve kopyalandı (${dB64.length} kar.).", "✓ Encrypted sync delta exported & copied (${dB64.length} chars).")
                                        } else {
                                            statusBanner = r.optString("message", "Delta export failed")
                                        }
                                    }
                                }) { Text(trEnNow("Delta", "Delta"), fontSize = 11.sp) }
                                TextButton(onClick = {
                                    scope.launch {
                                        withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.revokeLinkedDevice(dev.deviceIdHex)
                                        }
                                        linkedDevices = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.listLinkedDevices()
                                        }
                                    }
                                }) { Text(trEnNow("Kaldır", "Remove"), color = ext.dangerRed, fontSize = 11.sp) }
                            }
                        }
                        lastSyncDeltaB64?.let { db ->
                            Text(
                                trEnNow("Son Delta: ${db.take(28)}… (${db.length} kar.)", "Last Delta: ${db.take(28)}… (${db.length} chars)"),
                                style = MaterialTheme.typography.labelSmall,
                                color = ext.mutedText,
                            )
                        }
                        HorizontalDivider()
                        Text(trEnNow("İkincil Cihaz Eşitleme Deltası Uygula", "Apply Secondary Device Sync Delta"), fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                        OutlinedTextField(
                            value = applyDeltaDevId,
                            onValueChange = { applyDeltaDevId = it },
                            label = { Text(trEnNow("Cihaz ID (32-hex)", "Device ID (32-hex)")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = applyDeltaSyncKey,
                            onValueChange = { applyDeltaSyncKey = it },
                            label = { Text(trEnNow("Eşitleme Anahtarı (64-hex)", "Sync Key (64-hex)")) },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = applyDeltaB64,
                            onValueChange = { applyDeltaB64 = it },
                            label = { Text(trEnNow("Delta Verisi (Base64)", "Delta Payload (Base64)")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedButton(
                            enabled = applyDeltaDevId.trim().length == 32 && applyDeltaSyncKey.trim().length == 64 && applyDeltaB64.isNotBlank(),
                            onClick = {
                                val did = applyDeltaDevId.trim()
                                val sk = applyDeltaSyncKey.trim()
                                val db = applyDeltaB64.trim()
                                applyDeltaSyncKey = ""
                                applyDeltaB64 = ""
                                scope.launch {
                                    val r = withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.applyMultiDeviceSyncDelta(did, sk, db)
                                    }
                                    if (r.optString("status") == "ok") {
                                        val seq = r.optJSONObject("data")?.optLong("applied_sync_seq", 0L) ?: 0L
                                        statusBanner = trEnNow("✓ Cihaz eşitleme deltası uygulandı (Seq #$seq)!", "✓ Device sync delta applied (Seq #$seq)!")
                                        onRefreshAppState()
                                    } else {
                                        statusBanner = r.optString("message", "Apply delta failed")
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("Eşitleme Deltasını Uygula", "Apply Sync Delta"), fontSize = 12.sp) }
                        HorizontalDivider()
                        var companionRegInput by remember { mutableStateOf("") }
                        Text(
                            trEnNow("Bağımsız Alt-Kimlik Kaydı (Signal Sesame)", "Independent Device Sub-Identity (Signal Sesame)"),
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 12.sp,
                        )
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    val r = withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.prepareCompanionDeviceRegistration(
                                            newDeviceName.trim().ifBlank { "Companion" }
                                        )
                                    }
                                    val regB64 = r.optJSONObject("data")?.optString("registration_b64").orEmpty()
                                    if (r.optString("status") == "ok" && regB64.isNotBlank()) {
                                        org.shadow.app.security.ClipboardGuard.copySensitive(context, "companion_reg", regB64)
                                        statusBanner = trEnNow("✓ İkincil cihaz alt-kimliği üretildi ve panoya kopyalandı — Ana Cihaza yapıştırın.", "✓ Companion sub-identity generated & copied — paste on Primary Device.")
                                    } else {
                                        statusBanner = r.optString("message", "Companion registration failed")
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("Bu Cihaz İçin Alt-Kimlik Oluştur", "Generate Sub-Identity for This Device"), fontSize = 12.sp) }
                        OutlinedTextField(
                            value = companionRegInput,
                            onValueChange = { companionRegInput = it },
                            label = { Text(trEnNow("İkincil Cihaz Kayıt Kodu (Base64)", "Companion Registration Payload (Base64)")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            enabled = companionRegInput.trim().length > 24,
                            onClick = {
                                val reg = companionRegInput.trim()
                                companionRegInput = ""
                                scope.launch {
                                    val r = withContext(ShadowDispatchers.NetworkSyncIo) {
                                        ShadowCoreBridge.registerAndBroadcastCompanionDevice(reg)
                                    }
                                    val notified = r.optJSONObject("data")?.optInt("notified_contacts", 0) ?: 0
                                    statusBanner = if (r.optString("status") == "ok") {
                                        trEnNow("✓ İkincil cihaz onaylandı ve $notified kişiye SignedDeviceList duyuruldu!", "✓ Companion approved & SignedDeviceList broadcast to $notified contacts!")
                                    } else {
                                        r.optString("message", "Companion broadcast failed")
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("İkincil Cihazı Onayla ve Kişilere Duyur", "Approve Companion & Broadcast to Contacts"), fontSize = 12.sp) }
                    }
                }

                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(trEnNow("Çevrimdışı Yedek & Shamir (2/3) Anahtar Kurtarma", "Offline Backup & Shamir (2/3) Key Recovery"), fontWeight = FontWeight.Bold)
                        Text(
                            text = trEnNow("Sohbetleriniz hiçbir bulut sunucusuna yüklenmez. Yeni cihaza geçiş veya StrongBox bozulmasına karşı 2-of-3 Shamir kurtarma payları oluşturabilirsiniz.", "Your chats are never uploaded to any cloud. Generate 2-of-3 Shamir recovery shares to migrate devices or recover from StrongBox failure."),
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                        OutlinedTextField(
                            value = backupPass,
                            onValueChange = { backupPass = it },
                            label = { Text(trEnNow("Yedek / Taşıma Parolası (En az 6 karakter)", "Backup / Migration Passphrase (min 6 chars)")) },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = {
                                    VaultSessionManager.markSystemPickerLaunched()
                                    exportLauncher.launch(if (org.shadow.app.security.StealthStorageConfig.isChameleonBuild) "vault-backup.bin" else "shadow-yedek.shdw")
                                },
                                enabled = backupPass.length >= 6,
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.CloudUpload, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(trEnNow("Yedek Oluştur", "Export Backup"))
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
                                Text(trEnNow("Geri Yükle", "Restore Backup"))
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
                                        trEnNow("2/3 Shamir kurtarma payları üretildi (herhangi 2 pay hesabınızı kurtarır).", "2-of-3 Shamir recovery shares generated (any 2 shares recover your vault).")
                                    } else {
                                        trEnNow("Kurtarma payları üretilemedi.", "Could not generate recovery shares.")
                                    }
                                }
                            },
                            enabled = backupPass.length >= 6,
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("Shamir (2/3) Cihaz Taşıma Payları Üret", "Generate Shamir (2/3) Recovery Shares")) }
                        recoveryExport?.let { rec ->
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Button(
                                    onClick = {
                                        VaultSessionManager.markSystemPickerLaunched()
                                        exportRecoveryBundleLauncher.launch(if (org.shadow.app.security.StealthStorageConfig.isChameleonBuild) "vault-recovery.bin" else "piristu-kurtarma.shdw-recovery")
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(trEnNow(".shdw-recovery Paketini Kaydet (Zorunlu)", "Save .shdw-recovery Bundle (Required)"), fontSize = 12.sp)
                                }
                                rec.sharesB64.forEachIndexed { idx, fullShare ->
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text(
                                            text = trEnNow(
                                                "Pay ${idx + 1} (${fullShare.length} kar.): ${fullShare.take(20)}…${fullShare.takeLast(8)}",
                                                "Share ${idx + 1} (${fullShare.length} chars): ${fullShare.take(20)}…${fullShare.takeLast(8)}"
                                            ),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = ext.mutedText,
                                            modifier = Modifier.weight(1f),
                                        )
                                        TextButton(onClick = {
                                            org.shadow.app.security.ClipboardGuard.copySensitive(context, "recovery_share_${idx + 1}", fullShare)
                                            statusBanner = trEnNow("Pay ${idx + 1} TAMAMI panoya kopyalandı (30 sn sonra otomatik silinir).", "Full Share ${idx + 1} copied to clipboard (auto-clears in 30s).")
                                        }) { Text(trEnNow("Tam Kopyala", "Copy Full"), fontSize = 11.sp) }
                                    }
                                }
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                VaultSessionManager.markSystemPickerLaunched()
                                importRecoveryBundleLauncher.launch(arrayOf("*/*"))
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("Shamir (2/3) Paylarla Geri Yükle", "Restore With Shamir (2/3) Shares")) }
                        if (statusBanner != null) {
                            Text(statusBanner!!, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }

                // TUF Binary Transparency Release Verifier (`MIS-07`)
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(trEnNow("TUF İkili Şeffaflık (Binary Transparency) Doğrulayıcı", "TUF Binary Transparency Release Verifier"), fontWeight = FontWeight.Bold)
                        OutlinedButton(
                            onClick = {
                                VaultSessionManager.markSystemPickerLaunched()
                                tufBundlePicker.launch(arrayOf("application/json", "text/*", "*/*"))
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("TUF Paket Dosyasından Yükle (.json)", "Import TUF Bundle (.json)"), fontSize = 12.sp) }
                        if (tufReleaseB64.length > 512 || tufBtProofB64.length > 512) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        trEnNow(
                                            "✓ PQ TUF Paketi Hazır (Ver=${tufVerifierB64.length}c · Rel=${tufReleaseB64.length / 1024}KB · BT=${tufBtProofB64.length / 1024}KB · Bin=${tufBinaryB64.length}c)",
                                            "✓ PQ TUF Bundle Loaded (Ver=${tufVerifierB64.length}c · Rel=${tufReleaseB64.length / 1024}KB · BT=${tufBtProofB64.length / 1024}KB · Bin=${tufBinaryB64.length}c)"
                                        ),
                                        style = MaterialTheme.typography.labelSmall,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(onClick = {
                                        tufVerifierB64 = ""
                                        tufReleaseB64 = ""
                                        tufBtProofB64 = ""
                                        tufBinaryB64 = ""
                                        tufStatus = null
                                    }) { Text(trEnNow("Temizle", "Clear"), fontSize = 11.sp) }
                                }
                            }
                        } else {
                            OutlinedTextField(
                                value = tufVerifierB64,
                                onValueChange = { tufVerifierB64 = it },
                                label = { Text("TufReleaseVerifier (Base64)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = tufReleaseB64,
                                onValueChange = { tufReleaseB64 = it },
                                label = { Text("SignedTufRelease (Base64)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = tufBtProofB64,
                                onValueChange = { tufBtProofB64 = it },
                                label = { Text("BinaryTransparencyProof (Base64)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = tufBinaryB64,
                                onValueChange = { tufBinaryB64 = it },
                                label = { Text(trEnNow("İkili Özet / Paket (Base64)", "Release Binary (Base64)")) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        OutlinedButton(
                            enabled = tufVerifierB64.isNotBlank() && tufReleaseB64.isNotBlank() && tufBtProofB64.isNotBlank() && tufBinaryB64.isNotBlank(),
                            onClick = {
                                scope.launch {
                                    val r = withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.verifyTufRelease(
                                            tufVerifierB64,
                                            tufReleaseB64,
                                            tufBtProofB64,
                                            tufBinaryB64,
                                        )
                                    }
                                    tufStatus = if (r.optString("status") == "ok") {
                                        val v = r.optJSONObject("data")?.optLong("verified_version", 0L) ?: 0L
                                        onRefreshAppState()
                                        trEnNow("✓ TUF PQ imzası ve Binary Transparency kanıtı doğrulandı (v$v)!", "✓ TUF PQ signature & Binary Transparency verified (v$v)!")
                                    } else {
                                        r.optString("message", "TUF verification failed")
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(trEnNow("TUF Sürümünü Doğrula", "Verify TUF Release"), fontSize = 12.sp) }
                        tufStatus?.let {
                            Text(it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            if (showRecoveryRestoreDialog && !recoveryBundleToRestore.isNullOrBlank()) {
                AlertDialog(
                    onDismissRequest = { showRecoveryRestoreDialog = false },
                    title = { Text(trEnNow("Shamir (2/3) ile Geri Yükle", "Restore via Shamir (2/3)"), fontWeight = FontWeight.Bold) },
                    text = {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                trEnNow("Üretilen 3 paydan herhangi 2 tanesini aşağıya yapıştırın:", "Paste any 2 of your 3 Shamir recovery shares:"),
                                style = MaterialTheme.typography.bodySmall,
                            )
                            OutlinedTextField(
                                value = recoveryShare1,
                                onValueChange = { recoveryShare1 = it },
                                label = { Text(trEnNow("1. Shamir Payı (Base64)", "Share #1 (Base64)")) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = recoveryShare2,
                                onValueChange = { recoveryShare2 = it },
                                label = { Text(trEnNow("2. Shamir Payı (Base64)", "Share #2 (Base64)")) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    },
                    confirmButton = {
                        Button(
                            enabled = recoveryShare1.trim().length >= 16 && recoveryShare2.trim().length >= 16,
                            onClick = {
                                val b = recoveryBundleToRestore!!
                                val s1 = recoveryShare1.trim()
                                val s2 = recoveryShare2.trim()
                                showRecoveryRestoreDialog = false
                                recoveryShare1 = ""
                                recoveryShare2 = ""
                                recoveryBundleToRestore = null
                                scope.launch {
                                    val r = withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.importFromRecoveryShares(b, listOf(s1, s2))
                                    }
                                    if (r.optString("status") == "ok") {
                                        onRefreshAppState()
                                        statusBanner = trEnNow("✓ Shamir (2/3) kurtarma tamamlandı!", "✓ Shamir (2/3) recovery completed!")
                                    } else {
                                        statusBanner = r.optString("message", trEnNow("Kurtarma başarısız (paylar veya paket hatalı).", "Recovery failed (invalid shares or bundle)."))
                                    }
                                }
                            },
                        ) { Text(trEnNow("Kurtar", "Recover")) }
                    },
                    dismissButton = {
                        TextButton(onClick = { showRecoveryRestoreDialog = false }) { Text(trEnNow("İptal", "Cancel")) }
                    },
                )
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
                title = { Text(trEnNow("Profil", "Profile"), fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = {
                        onEnsureInvite(false)
                        showMyQrCard = true
                    }) {
                        Icon(Icons.Rounded.QrCode, contentDescription = trEnNow("QR Kartım", "My QR Card"))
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
                                    contentDescription = trEnNow("Fotoğraf değiştir", "Change photo"),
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
                            text = selfProfile.bio.ifBlank { trEnNow("Müsait", "Available") },
                            style = MaterialTheme.typography.bodySmall,
                            color = ext.mutedText,
                        )
                    }
                    IconButton(onClick = { showEditProfileDialog = true }) {
                        Icon(Icons.Rounded.Edit, contentDescription = trEnNow("Profili düzenle", "Edit profile"))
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
                        headlineContent = { Text(trEnNow("Kayıtlı Mesajlar", "Saved Messages"), fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(trEnNow("Kişisel şifreli notlarınız ve dosyalarınız", "Your personal encrypted notes and files")) },
                        leadingContent = { Icon(Icons.Rounded.Bookmark, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable(onClick = onOpenSavedMessages),
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text(trEnNow("Yıldızlı Mesajlar", "Starred Messages"), fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(trEnNow("${starredMessages.size} yıldızlı mesaj", "${starredMessages.size} starred messages")) },
                        leadingContent = { Icon(Icons.Rounded.Star, contentDescription = null, tint = Color(0xFFF59E0B)) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { setSubPage(ProfileSubPage.StarredMessages) },
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text(trEnNow("Sohbet Klasörleri", "Chat Folders"), fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(trEnNow("Sohbetlerinizi özel klasörlerle düzenleyin", "Organize chats into custom folders")) },
                        leadingContent = { Icon(Icons.Rounded.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { setSubPage(ProfileSubPage.Folders) },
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
                        headlineContent = { Text(trEnNow("Görünüm ve Sohbetler", "Appearance & Chats"), fontWeight = FontWeight.Medium) },
                        supportingContent = {
                            Text("${ShadowThemeMode.fromWire(selfProfile.themeMode).displayLabel} · ${ShadowAccentPalette.fromWire(selfProfile.accentPalette).displayLabel}")
                        },
                        leadingContent = { Icon(Icons.Rounded.Palette, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { setSubPage(ProfileSubPage.Appearance) },
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text(trEnNow("Bildirimler ve Sesler", "Notifications & Sounds"), fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(trEnNow("Önizleme gizliliği ve titreşim", "Preview privacy and vibration")) },
                        leadingContent = { Icon(Icons.Rounded.Notifications, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { setSubPage(ProfileSubPage.Notifications) },
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text(trEnNow("Gizlilik ve Güvenlik", "Privacy & Security"), fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(trEnNow("Kaybolan mesajlar, uygulama gizleme, kilitleme", "Disappearing messages, camouflage, vault lock")) },
                        leadingContent = { Icon(Icons.Rounded.Security, contentDescription = null, tint = ext.verifiedGreen) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { setSubPage(ProfileSubPage.PrivacyAndSecurity) },
                    )
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    ListItem(
                        headlineContent = { Text(trEnNow("Veri ve Yedekleme", "Data & Backups"), fontWeight = FontWeight.Medium) },
                        supportingContent = { Text(trEnNow("Çevrimdışı şifreli yedek oluştur ve geri yükle", "Create and restore offline encrypted .shdw backups")) },
                        leadingContent = { Icon(Icons.Rounded.CloudUpload, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        trailingContent = { Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null) },
                        modifier = Modifier.clickable { setSubPage(ProfileSubPage.StorageAndBackup) },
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
            title = { Text(trEnNow("Profili Düzenle", "Edit Profile"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(trEnNow("Görünen Ad", "Display Name")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = handle,
                        onValueChange = { handle = it },
                        label = { Text(trEnNow("Kullanıcı Etiketi (Örn. @deniz)", "Handle (e.g., @alex)")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = bio,
                        onValueChange = { bio = it },
                        label = { Text(trEnNow("Hakkımda", "About")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(trEnNow("Müsait", "Available"), trEnNow("Meşgul", "Busy"), trEnNow("Toplantıda", "In a meeting")).forEach { preset ->
                            FilterChip(selected = bio == preset, onClick = { bio = preset }, label = { Text(preset, fontSize = 11.sp) })
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    onUpdateProfile(name.trim(), bio.trim(), handle.trim(), null, null, null, null, null, null, null, false, null)
                    showEditProfileDialog = false
                }) { Text(trEnNow("Kaydet", "Save")) }
            },
            dismissButton = {
                TextButton(onClick = { showEditProfileDialog = false }) { Text(trEnNow("İptal", "Cancel")) }
            },
        )
    }

    if (showMyQrCard) {
        QrProfileCardDialog(
            title = selfProfile.displayName,
            subtitle = trEnNow("Arkadaşlarınız bu sabit QR kodu okutarak veya kısa bağlantıyla size güvenle ulaşabilir.", "Friends can scan this static QR code or use your short invite link to pair securely."),
            payloadUri = inviteBundle?.uri ?: "",
            offlineCardUri = inviteBundle?.offlineUri,
            ownerName = selfProfile.displayName,
            onScanCode = onOpenQrScanner,
            onRegenerate = { onEnsureInvite(true) },
            onDismiss = { showMyQrCard = false },
        )
    }
}

private fun readBoundedProfileStream(stream: InputStream, maxBytes: Int): ByteArray? {
    val out = ByteArrayOutputStream()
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
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = trEnNow("Geri", "Back"))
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
