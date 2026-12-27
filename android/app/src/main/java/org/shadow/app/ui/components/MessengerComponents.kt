package org.shadow.app.ui.components

import org.shadow.app.ui.trEnNow

import android.content.Intent
import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bookmark
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DoneAll
import androidx.compose.material.icons.rounded.Group
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.ClipboardGuard
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.theme.LocalShadowColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val AvatarGradients = listOf(
    listOf(Color(0xFF0EA5E9), Color(0xFF2563EB)),
    listOf(Color(0xFF10B981), Color(0xFF059669)),
    listOf(Color(0xFF8B5CF6), Color(0xFF6D28D9)),
    listOf(Color(0xFFF59E0B), Color(0xFFD97706)),
    listOf(Color(0xFFEC4899), Color(0xFFDB2777)),
    listOf(Color(0xFF14B8A6), Color(0xFF0D9488)),
)

/**
 * Modern WhatsApp / Signal / Telegram style circular avatar with gradient initials,
 * optional encrypted Bitmap photo, optional 24h story ring, and optional verified badge.
 */
@Composable
fun ShadowAvatar(
    name: String,
    modifier: Modifier = Modifier,
    size: Dp = 48.dp,
    bitmap: Bitmap? = null,
    isSavedMessages: Boolean = false,
    isGroup: Boolean = false,
    hasUnviewedStory: Boolean = false,
    isVerified: Boolean = false,
    colorSeed: Int? = null,
) {
    val ext = LocalShadowColors.current
    val idx = Math.floorMod(colorSeed ?: name.hashCode(), AvatarGradients.size)
    val gradient = AvatarGradients[idx]
    val initials = remember(name) {
        name.trim()
            .split(" ")
            .filter { it.isNotBlank() }
            .take(2)
            .map { it.first().uppercaseChar() }
            .joinToString("")
            .ifEmpty { "?" }
    }

    Box(modifier = modifier, contentAlignment = Alignment.Center) {
        val ringMod = if (hasUnviewedStory) {
            Modifier
                .size(size + 6.dp)
                .border(
                    width = 2.5.dp,
                    brush = Brush.linearGradient(listOf(ext.storyRingStart, ext.storyRingEnd)),
                    shape = CircleShape,
                )
                .padding(3.dp)
        } else {
            Modifier.size(size)
        }

        Box(
            modifier = ringMod
                .clip(CircleShape)
                .background(Brush.linearGradient(gradient)),
            contentAlignment = Alignment.Center,
        ) {
            when {
                isSavedMessages -> {
                    Icon(
                        imageVector = Icons.Rounded.Bookmark,
                        contentDescription = trEnNow("Kayıtlı Mesajlar", "Saved Messages"),
                        tint = Color.White,
                        modifier = Modifier.size(size * 0.48f),
                    )
                }
                bitmap != null -> {
                    Image(
                        bitmap = bitmap.asImageBitmap(),
                        contentDescription = name,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.matchParentSize(),
                    )
                }
                isGroup && initials.length == 1 -> {
                    Icon(
                        imageVector = Icons.Rounded.Group,
                        contentDescription = name,
                        tint = Color.White,
                        modifier = Modifier.size(size * 0.5f),
                    )
                }
                else -> {
                    Text(
                        text = initials,
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = (size.value * 0.36f).sp,
                    )
                }
            }
        }

        if (isVerified) {
            Surface(
                shape = CircleShape,
                color = MaterialTheme.colorScheme.surface,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .size((size.value * 0.36f).dp.coerceAtLeast(16.dp)),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Verified,
                    contentDescription = trEnNow("Doğrulandı", "Verified"),
                    tint = ext.verifiedGreen,
                    modifier = Modifier.padding(1.5.dp),
                )
            }
        }
    }
}

/**
 * Clean vector message delivery tick (`pending` / `sent` / `delivered` / `read`).
 */
@Composable
fun DeliveryTickIcon(
    state: String,
    tintDefault: Color,
    modifier: Modifier = Modifier,
) {
    val ext = LocalShadowColors.current
    val (icon, tint) = when (state.lowercase()) {
        "queued", "queuedinoutbox" -> Icons.Rounded.Schedule to tintDefault.copy(alpha = 0.7f)
        "sent", "senttomixnet" -> Icons.Rounded.Check to tintDefault.copy(alpha = 0.8f)
        "delivered" -> Icons.Rounded.DoneAll to tintDefault.copy(alpha = 0.85f)
        "read" -> Icons.Rounded.DoneAll to ext.verifiedGreen
        else -> Icons.Rounded.Check to tintDefault.copy(alpha = 0.75f)
    }
    Icon(
        imageVector = icon,
        contentDescription = state,
        tint = tint,
        modifier = modifier.size(15.dp),
    )
}

/**
 * Visual QR Invite Card dialog (hides raw `shadow://` links behind a clean shareable card!).
 */
@Composable
fun QrProfileCardDialog(
    title: String,
    subtitle: String,
    payloadUri: String,
    onRegenerate: (() -> Unit)? = null,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val isReady = payloadUri.isNotBlank() && !payloadUri.endsWith("/hazirlaniyor")
    val frames = remember(payloadUri) {
        SecureMediaAndNfcManager.splitIntoAnimatedQrFrames(payloadUri)
    }
    var frameIdx by remember(payloadUri) { mutableIntStateOf(0) }
    var actionNote by remember(payloadUri) { mutableStateOf<String?>(null) }

    LaunchedEffect(frames) {
        if (frames.size > 1) {
            while (true) {
                delay(450L)
                frameIdx = (frameIdx + 1) % frames.size
            }
        }
    }

    val currentFramePayload = frames.getOrElse(frameIdx) { payloadUri }
    val matrix = remember(currentFramePayload) {
        SecureMediaAndNfcManager.renderOpticalCodeMatrix(currentFramePayload)
    }

    val saveCardLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { destUri ->
        VaultSessionManager.markSystemPickerFinished()
        if (destUri != null && isReady) {
            scope.launch {
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openOutputStream(destUri)?.use { out ->
                            out.write(payloadUri.toByteArray(Charsets.UTF_8))
                        } != null
                    }.getOrDefault(false)
                }
                actionNote = if (ok) {
                    trEnNow("Davet kartı kaydedildi!", "Invite card saved!")
                } else {
                    trEnNow("Kaydetme başarısız.", "Failed to save.")
                }
            }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(title, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    if (isReady) subtitle else trEnNow("Tek kullanımlık davet anahtarı üretiliyor...", "Generating one-time invite key..."),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
            }
        },
        text = {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = Color.White,
                    shadowElevation = 2.dp,
                    modifier = Modifier.padding(4.dp),
                ) {
                    Canvas(
                        modifier = Modifier
                            .size(210.dp)
                            .padding(14.dp)
                    ) {
                        val rows = matrix.size
                        val cols = if (rows > 0) matrix[0].size else 1
                        val cellPx = size.width / maxOf(rows, cols)
                        for (y in 0 until rows) {
                            for (x in 0 until cols) {
                                if (matrix[y][x]) {
                                    drawRect(
                                        color = Color(0xFF0F172A),
                                        topLeft = Offset(x * cellPx, y * cellPx),
                                        size = Size(cellPx + 0.5f, cellPx + 0.5f),
                                    )
                                }
                            }
                        }
                    }
                }
                if (isReady && frames.size > 1) {
                    Text(
                        text = trEnNow(
                            "Animasyonlu PQ-QR · Kare ${frameIdx + 1} / ${frames.size}",
                            "Animated PQ-QR · Frame ${frameIdx + 1} / ${frames.size}"
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Medium,
                    )
                }
                actionNote?.let { note ->
                    Text(
                        text = note,
                        style = MaterialTheme.typography.labelSmall,
                        color = LocalShadowColors.current.verifiedGreen,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        enabled = isReady,
                        onClick = {
                            ClipboardGuard.copySensitive(
                                context = context,
                                label = trEnNow("Piristu Davet", "Piristu Invite"),
                                secretText = payloadUri,
                            )
                            actionNote = trEnNow("Panoya kopyalandı (30 sn)", "Copied to clipboard (auto-clears in 30s)")
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEnNow("Kopyala", "Copy"))
                    }
                    Button(
                        enabled = isReady,
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, payloadUri)
                            }
                            runCatching {
                                context.startActivity(Intent.createChooser(sendIntent, trEnNow("Davet Bağlantısını Paylaş", "Share Invite Link")))
                            }.onFailure {
                                VaultSessionManager.markSystemPickerFinished()
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEnNow("Paylaş", "Share"))
                    }
                }
                OutlinedButton(
                    enabled = isReady,
                    onClick = {
                        VaultSessionManager.markSystemPickerLaunched()
                        val defaultName = if (payloadUri.startsWith("shadow://group-join/")) {
                            "group_invite.shadowcard"
                        } else {
                            "contact_invite.shadowcard"
                        }
                        saveCardLauncher.launch(defaultName)
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(trEnNow("Kart Dosyası Kaydet (.shadowcard)", "Save Card File (.shadowcard)"), fontSize = 12.sp)
                }
            }
        },
        dismissButton = if (onRegenerate != null) {
            {
                TextButton(onClick = onRegenerate) {
                    Text(trEnNow("Yeni Davet", "New Invite"))
                }
            }
        } else null,
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(trEnNow("Kapat", "Close"))
            }
        },
    )
}

/**
 * Warm, approachable empty-state illustration card for empty tabs.
 */
@Composable
fun EmptyStateView(
    icon: ImageVector,
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 32.dp, vertical = 40.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Surface(
            shape = CircleShape,
            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
            modifier = Modifier.size(68.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(34.dp),
                )
            }
        }
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
        )
        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        if (actionLabel != null && onAction != null) {
            Spacer(modifier = Modifier.height(6.dp))
            Button(onClick = onAction, shape = RoundedCornerShape(14.dp)) {
                Text(actionLabel)
            }
        }
    }
}

fun formatReadableBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.getDefault(), "%.1f KB", kb)
    val mb = kb / 1024.0
    return String.format(Locale.getDefault(), "%.1f MB", mb)
}

fun formatDurationSecs(totalSecs: Long): String {
    val mins = totalSecs / 60
    val secs = totalSecs % 60
    return String.format(Locale.getDefault(), "%02d:%02d", mins, secs)
}

fun formatTimeLabel(unixSecs: Long): String {
    if (unixSecs <= 0L) return ""
    val nowSecs = System.currentTimeMillis() / 1000L
    val diff = nowSecs - unixSecs
    return when {
        diff < 60 -> trEnNow("Şimdi", "Now")
        diff < 86_400 -> SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(unixSecs * 1000L))
        diff < 172_800 -> trEnNow("Dün", "Yesterday")
        else -> SimpleDateFormat("d MMM", Locale.getDefault()).format(Date(unixSecs * 1000L))
    }
}
