package org.shadow.app.ui.groups

import org.shadow.app.ui.trEnNow

import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiInviteBundle
import org.shadow.app.bridge.UiInvitePreview
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.components.QrCodeScannerOverlay
import org.shadow.app.ui.components.QrProfileCardDialog
import org.shadow.app.ui.theme.LocalShadowColors

/**
 * Clean Step-by-Step Group Creation & Group Invite Join Dialog (WhatsApp / Telegram flow).
 * Includes Live Cryptographic Invite Validation, Camera/Gallery QR Scanner, 1-Tap Clipboard
 * Extraction, and Offline `.shadowcard` Support!
 */
@Composable
fun CreateOrJoinGroupDialog(
    lastCreatedJoinBundle: UiInviteBundle?,
    onCreateGroup: (title: String, description: String) -> Unit,
    onJoinGroupViaLink: (uri: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ext = LocalShadowColors.current
    var mode by remember { mutableIntStateOf(0) } // 0 = Create, 1 = Join via Invite
    var title by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var joinLink by remember { mutableStateOf("") }
    var showShareQr by remember { mutableStateOf(false) }
    var showGroupQrScanner by remember { mutableStateOf(false) }
    var groupPreview by remember { mutableStateOf<UiInvitePreview?>(null) }
    var groupValidationError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(joinLink, mode) {
        if (mode != 1 || joinLink.isBlank()) {
            groupPreview = null
            groupValidationError = null
            return@LaunchedEffect
        }
        val extracted = SecureMediaAndNfcManager.extractPairingUri(joinLink)
        if (extracted == null) {
            groupPreview = null
            groupValidationError = trEnNow(
                "Geçerli bir Piristu grup davet bağlantısı bulunamadı (piristu://g/...).",
                "No valid Piristu group invite link detected (expected piristu://g/...)."
            )
            return@LaunchedEffect
        }
        val prev = withContext(ShadowDispatchers.CryptoIo) {
            ShadowCoreBridge.inspectInviteUri(extracted)
        }
        if (prev == null || prev.kind != "group") {
            groupPreview = null
            groupValidationError = trEnNow(
                "Bu bağlantı geçerli bir grup daveti değil veya imzası bozuk.",
                "This link is not a valid group invite or has an invalid signature."
            )
        } else if (prev.isExpired) {
            groupPreview = prev
            groupValidationError = trEnNow(
                "Bu grup davetinin süresi dolmuş.",
                "This group invite has expired."
            )
        } else {
            groupPreview = prev
            groupValidationError = null
        }
    }

    val groupCardPicker = rememberLauncherForActivityResult(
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
                    joinLink = SecureMediaAndNfcManager.extractPairingUri(txt) ?: txt
                }
            }
        }
    }

    if (showGroupQrScanner) {
        QrCodeScannerOverlay(
            title = trEnNow("Grup Davet QR Kodunu Tara", "Scan Group Invite QR Code"),
            onPasteLinkManually = {
                showGroupQrScanner = false
                mode = 1
            },
            onQrScanned = { rawScanned ->
                showGroupQrScanner = false
                val extracted = SecureMediaAndNfcManager.extractPairingUri(rawScanned) ?: rawScanned.trim()
                val kind = SecureMediaAndNfcManager.classifyPairingUri(extracted)
                if (kind == SecureMediaAndNfcManager.PairingUriKind.GROUP_COMPACT ||
                    kind == SecureMediaAndNfcManager.PairingUriKind.GROUP_FULL
                ) {
                    onJoinGroupViaLink(extracted)
                    onDismiss()
                } else {
                    joinLink = extracted
                    mode = 1
                }
            },
            onDismiss = { showGroupQrScanner = false },
        )
        return
    }

    if (showShareQr) {
        QrProfileCardDialog(
            title = trEnNow("Grup Davet Kartı", "Group Invite Card"),
            subtitle = trEnNow("Katılmasını istediğiniz kişilere bu sabit QR kodu gösterin veya kısa bağlantıyı paylaşın.", "Show this static QR code or share the short invite link so others can join."),
            payloadUri = lastCreatedJoinBundle?.uri ?: "",
            offlineCardUri = lastCreatedJoinBundle?.offlineUri,
            ownerName = lastCreatedJoinBundle?.displayName?.ifBlank { title.trim().ifBlank { null } },
            onDismiss = {
                showShareQr = false
                onDismiss()
            },
        )
        return
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (mode == 0) trEnNow("Yeni Grup Oluştur", "Create New Group") else trEnNow("Gruba Katıl", "Join Group"), fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = mode == 0,
                        onClick = { mode = 0 },
                        label = { Text(trEnNow("Grup Oluştur", "Create Group")) },
                    )
                    FilterChip(
                        selected = mode == 1,
                        onClick = {
                            mode = 1
                            if (joinLink.isBlank()) {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                val clip = cm?.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
                                val extUri = SecureMediaAndNfcManager.extractPairingUri(clip)
                                if (extUri != null && (extUri.contains("://g/") || extUri.contains("://group-join/"))) {
                                    joinLink = extUri
                                }
                            }
                        },
                        label = { Text(trEnNow("Davetle Katıl", "Join via Invite")) },
                    )
                }
                if (mode == 0) {
                    OutlinedTextField(
                        value = title,
                        onValueChange = { title = it },
                        label = { Text(trEnNow("Grup Adı", "Group Name")) },
                        placeholder = { Text(trEnNow("Örn. Aile Grubu, Proje Ekibi", "e.g., Family Group, Project Team")) },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = description,
                        onValueChange = { description = it },
                        label = { Text(trEnNow("Açıklama (İsteğe bağlı)", "Description (Optional)")) },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                    if (joinLink.length > 512) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = trEnNow("✓ Çevrimdışı Grup Davet Kartı (${(joinLink.length + 512) / 1024} KB)", "✓ Offline Group Invite Card (${(joinLink.length + 512) / 1024} KB)"),
                                    fontWeight = FontWeight.SemiBold,
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = { joinLink = "" }) {
                                    Text(trEnNow("Temizle", "Clear"), fontSize = 12.sp)
                                }
                            }
                        }
                    } else {
                        OutlinedTextField(
                            value = joinLink,
                            onValueChange = { joinLink = it },
                            label = { Text(trEnNow("Grup Davet Bağlantısı (piristu://g/...)", "Group Invite Link (piristu://g/...)")) },
                            placeholder = { Text(trEnNow("Bağlantıyı yapıştırın...", "Paste invite link...")) },
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    groupValidationError?.let { err ->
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
                    } ?: groupPreview?.let { prev ->
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = ext.verifiedGreen.copy(alpha = 0.14f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = "✓ ${trEnNow("Grup Daveti", "Group Invite")} · ${prev.displayName}",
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
                                val clip = cm?.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
                                joinLink = SecureMediaAndNfcManager.extractPairingUri(clip) ?: clip.trim()
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(trEnNow("Yapıştır", "Paste"), maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { showGroupQrScanner = true },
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
                            groupCardPicker.launch(arrayOf("text/*", "application/octet-stream", "*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(trEnNow("Çevrimdışı Kart Dosyası Seç (.shadowcard)", "Select Offline Card File (.shadowcard)"), fontSize = 12.sp)
                    }
                }
                Spacer(modifier = Modifier.height(2.dp))
            }
        },
        confirmButton = {
            Button(
                enabled = if (mode == 0) title.trim().isNotEmpty() else (joinLink.isNotBlank() && groupValidationError == null && groupPreview != null),
                onClick = {
                    if (mode == 0 && title.trim().isNotEmpty()) {
                        onCreateGroup(title.trim(), description.trim())
                        showShareQr = true
                    } else if (mode == 1 && joinLink.trim().isNotEmpty()) {
                        val extracted = SecureMediaAndNfcManager.extractPairingUri(joinLink) ?: joinLink.trim()
                        onJoinGroupViaLink(extracted)
                        onDismiss()
                    }
                },
            ) {
                Text(if (mode == 0) trEnNow("Grubu Oluştur", "Create Group") else trEnNow("Gruba Katıl", "Join Group"))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(trEnNow("İptal", "Cancel")) }
        },
    )
}
