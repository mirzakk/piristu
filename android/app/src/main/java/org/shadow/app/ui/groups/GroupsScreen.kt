package org.shadow.app.ui.groups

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
import androidx.compose.runtime.setValue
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
            runCatching {
                val txt = context.contentResolver.openInputStream(fileUri)?.bufferedReader()?.use { it.readText() }.orEmpty().trim()
                if (txt.isNotBlank()) joinLink = txt
            }
        }
    }

    if (showShareQr && !lastCreatedJoinUri.isNullOrBlank()) {
        QrProfileCardDialog(
            title = "Grup Davet Kartı",
            subtitle = "Katılmasını istediğiniz kişilere bu QR kodu gösterin veya Paylaş ile gönderin.",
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
        title = { Text(if (mode == 0) "Yeni Grup Oluştur" else "Gruba Katıl", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = mode == 0,
                        onClick = { mode = 0 },
                        label = { Text("Grup Oluştur") },
                    )
                    FilterChip(
                        selected = mode == 1,
                        onClick = { mode = 1 },
                        label = { Text("Davetle Katıl") },
                    )
                }
                if (mode == 0) {
                    OutlinedTextField(
                        value = title,
                        onValueChange = { title = it },
                        label = { Text("Grup Adı") },
                        placeholder = { Text("Örn. Aile Grubu, Proje Ekibi") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = description,
                        onValueChange = { description = it },
                        label = { Text("Açıklama (İsteğe bağlı)") },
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
                                    text = "  ✓ Grup Davet Kartı (${(joinLink.length + 512) / 1024} KB)",
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = { joinLink = "" }) {
                                    Text("Temizle")
                                }
                            }
                        }
                    } else {
                        OutlinedTextField(
                            value = joinLink,
                            onValueChange = { joinLink = it },
                            label = { Text("Grup Davet Bağlantısı") },
                            placeholder = { Text("Panodan yapıştırın...") },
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
                        Text("Panodan Yapıştır")
                    }
                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            groupCardPicker.launch(arrayOf("text/*", "application/octet-stream", "*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Kart Dosyası Seç (.shadowcard)")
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
                Text(if (mode == 0) "Grubu Oluştur" else "Gruba Katıl")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("İptal") }
        },
    )
}
