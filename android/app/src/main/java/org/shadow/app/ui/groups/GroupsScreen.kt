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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.components.QrProfileCardDialog

/**
 * Clean Step-by-Step Group Creation & Group Invite Join Dialog (WhatsApp / Telegram flow).
 * Groups live naturally inside the `Sohbetler` tab (under `Gruplar` folder filter) without
 * crowding the bottom navigation bar!
 */
@Composable
fun CreateOrJoinGroupDialog(
    lastCreatedJoinUri: String?,
    onCreateGroup: (title: String, description: String) -> Unit,
    onJoinGroupViaLink: (uri: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var mode by remember { mutableIntStateOf(0) } // 0 = Create, 1 = Join via Invite
    var title by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var joinLink by remember { mutableStateOf("") }
    var showShareQr by remember { mutableStateOf(false) }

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
                if (!txt.isNullOrBlank()) joinLink = txt
            }
        }
    }

    if (showShareQr && !lastCreatedJoinUri.isNullOrBlank()) {
        QrProfileCardDialog(
            title = trEnNow("Grup Davet Kartı", "Group Invite Card"),
            subtitle = trEnNow("Katılmasını istediğiniz kişilere bu QR kodu gösterin veya Paylaş ile gönderin.", "Show this QR code or tap Share so others can join."),
            payloadUri = lastCreatedJoinUri,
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
                        onClick = { mode = 1 },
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
                        androidx.compose.material3.Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = androidx.compose.material3.MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = trEnNow("  ✓ Grup Davet Kartı (${(joinLink.length + 512) / 1024} KB)", "  ✓ Group Invite Card (${(joinLink.length + 512) / 1024} KB)"),
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = { joinLink = "" }) {
                                    Text(trEnNow("Temizle", "Clear"))
                                }
                            }
                        }
                    } else {
                        OutlinedTextField(
                            value = joinLink,
                            onValueChange = { joinLink = it },
                            label = { Text(trEnNow("Grup Davet Bağlantısı", "Group Invite Link")) },
                            placeholder = { Text(trEnNow("Panodan yapıştırın...", "Paste from clipboard...")) },
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            val clip = cm?.primaryClip?.getItemAt(0)?.text?.toString().orEmpty().trim()
                            if (clip.isNotBlank()) joinLink = clip
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEnNow("Panodan Yapıştır", "Paste from Clipboard"))
                    }
                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            groupCardPicker.launch(arrayOf("text/*", "application/octet-stream", "*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(trEnNow("Kart Dosyası Seç (.shadowcard)", "Select Card File (.shadowcard)"))
                    }
                }
                Spacer(modifier = Modifier.height(2.dp))
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (mode == 0 && title.trim().isNotEmpty()) {
                        onCreateGroup(title.trim(), description.trim())
                        onDismiss()
                    } else if (mode == 1 && joinLink.trim().isNotEmpty()) {
                        onJoinGroupViaLink(joinLink.trim())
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
