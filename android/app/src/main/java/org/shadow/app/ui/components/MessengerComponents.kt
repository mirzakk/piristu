package org.shadow.app.ui.components

import org.shadow.app.ui.trEnNow

import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bookmark
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DoneAll
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Group
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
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
import org.shadow.app.hardware.ShadowHcePairingService
import org.shadow.app.security.ClipboardGuard
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.theme.LocalShadowColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import org.shadow.app.runBestEffort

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
        "failed" -> Icons.Rounded.ErrorOutline to ext.dangerRed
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
 * Flagship Static QR Invite Card Dialog (ZERO flickering, razor-sharp integer-scaled ISO-18004
 * QR with 4-module quiet zone, automatic screen brightness boost, Copy/Share Link, Save QR PNG,
 * Offline `.shadowcard` export, and 1-tap switch to QR Scanner!).
 */
@Composable
fun QrProfileCardDialog(
    title: String,
    subtitle: String,
    payloadUri: String,
    offlineCardUri: String? = null,
    ownerName: String? = null,
    onScanCode: (() -> Unit)? = null,
    onRegenerate: (() -> Unit)? = null,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val isReady = payloadUri.isNotBlank() && !payloadUri.endsWith("/hazirlaniyor")
    val frames = remember(payloadUri) {
        if (isReady) SecureMediaAndNfcManager.splitIntoAnimatedQrFrames(payloadUri) else emptyList()
    }
    var frameIdx by remember(payloadUri) { mutableIntStateOf(0) }
    var actionNote by remember(payloadUri) { mutableStateOf<String?>(null) }

    // Gently elevate screen brightness cleanly to 0.74f (avoids OLED 90% white-bloom glare on
    // receiving cameras while keeping dim screens crisp!) and restore automatically on dismiss!
    DisposableEffect(Unit) {
        val act = context as? Activity
        val prevBrightness = act?.window?.attributes?.screenBrightness ?: -1f
        if (act != null && prevBrightness < 0.74f) {
            runBestEffort {
                val lp = act.window.attributes
                lp.screenBrightness = 0.74f
                act.window.attributes = lp
            }
        }
        onDispose {
            if (act != null) {
                runBestEffort {
                    val lp = act.window.attributes
                    lp.screenBrightness = prevBrightness
                    act.window.attributes = lp
                }
            }
        }
    }

    // Arm HCE pairing URI whenever a ready invite QR card is visible
    LaunchedEffect(payloadUri, isReady) {
        if (isReady && payloadUri.length <= 1400) {
            ShadowHcePairingService.activePairingUri = payloadUri
        }
    }

    // Compact `piristu://i/...` (~265 chars) and `piristu://g/...` (~280 chars) ALWAYS have
    // frames.size == 1 (100% STATIC, NEVER FLICKERS!). Slow 1.1s fallback only for legacy >1400B URIs.
    LaunchedEffect(frames) {
        if (frames.size > 1) {
            while (true) {
                delay(1100L)
                frameIdx = (frameIdx + 1) % frames.size
            }
        }
    }

    val currentFramePayload = frames.getOrElse(frameIdx) { "" }
    var qrBitmap by remember { mutableStateOf<Bitmap?>(null) }
    LaunchedEffect(currentFramePayload, isReady) {
        if (!isReady || currentFramePayload.isBlank()) {
            qrBitmap = null
        } else {
            // Let GC collect detached bitmaps safely — NEVER synchronously recycle while Skia
            // RenderThread may still hold the previous frame's draw list!
            qrBitmap = withContext(Dispatchers.Default) {
                SecureMediaAndNfcManager.renderQrBitmap(currentFramePayload, 880)
            }
        }
    }

    val saveQrPngLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("image/png")
    ) { destUri ->
        VaultSessionManager.markSystemPickerFinished()
        if (destUri != null && isReady) {
            scope.launch {
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        val pngBytes = SecureMediaAndNfcManager.renderShareableQrCardPng(
                            title = ownerName?.ifBlank { title } ?: title,
                            subtitle = trEnNow("${org.shadow.app.security.StealthStorageConfig.brandName()} Güvenli Davet QR Kodu", "${org.shadow.app.security.StealthStorageConfig.brandName()} Secure Invite QR Code"),
                            payload = payloadUri,
                        )
                        context.contentResolver.openOutputStream(destUri)?.use { out ->
                            out.write(pngBytes)
                        } != null
                    }.getOrDefault(false)
                }
                actionNote = if (ok) {
                    trEnNow("✓ QR görseli (PNG) kaydedildi!", "✓ QR image (PNG) saved!")
                } else {
                    trEnNow("QR görseli kaydedilemedi.", "Failed to save QR image.")
                }
            }
        }
    }

    val saveCardLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { destUri ->
        VaultSessionManager.markSystemPickerFinished()
        if (destUri != null && isReady) {
            scope.launch {
                val exportPayload = offlineCardUri?.takeIf { it.isNotBlank() } ?: payloadUri
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openOutputStream(destUri)?.use { out ->
                            out.write(exportPayload.toByteArray(Charsets.UTF_8))
                        } != null
                    }.getOrDefault(false)
                }
                actionNote = if (ok) {
                    trEnNow("✓ Çevrimdışı davet kartı kaydedildi!", "✓ Offline invite card saved!")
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
                if (!ownerName.isNullOrBlank()) {
                    ShadowAvatar(name = ownerName, size = 46.dp, isVerified = true)
                    Spacer(modifier = Modifier.height(6.dp))
                }
                Text(title, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    if (isReady) subtitle else trEnNow("Tek kullanımlık Post-Kuantum davet hazırlanıyor...", "Preparing single-use Post-Quantum invite..."),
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
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                Surface(
                    shape = RoundedCornerShape(22.dp),
                    color = Color.White,
                    shadowElevation = 4.dp,
                    modifier = Modifier.padding(2.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(248.dp)
                            .padding(8.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        val bmp = qrBitmap
                        if (isReady && bmp != null && !bmp.isRecycled) {
                            Image(
                                bitmap = bmp.asImageBitmap(),
                                contentDescription = title,
                                contentScale = ContentScale.Fit,
                                filterQuality = FilterQuality.None,
                                modifier = Modifier.size(232.dp),
                            )
                        } else {
                            CircularProgressIndicator(modifier = Modifier.size(36.dp))
                        }
                    }
                }
                if (isReady) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.5f),
                    ) {
                        Text(
                            text = if (frames.size <= 1) {
                                trEnNow(
                                    "✓ Sabit PQ-QR · ${payloadUri.length} kar. · 24 saat geçerli",
                                    "✓ Static PQ-QR · ${payloadUri.length} chars · Valid 24h"
                                )
                            } else {
                                trEnNow(
                                    "Çoklu PQ-QR · Kare ${frameIdx + 1} / ${frames.size}",
                                    "Multi-Part PQ-QR · Frame ${frameIdx + 1} / ${frames.size}"
                                )
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        )
                    }
                }
                actionNote?.let { note ->
                    Text(
                        text = note,
                        style = MaterialTheme.typography.labelSmall,
                        color = LocalShadowColors.current.verifiedGreen,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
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
                                label = trEnNow("Davet Bağlantısı", "Invite Link"),
                                secretText = payloadUri,
                            )
                            actionNote = trEnNow("✓ Kısa bağlantı panoya kopyalandı (30 sn)", "✓ Short invite link copied (auto-clears in 30s)")
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEnNow("Kopyala", "Copy"), maxLines = 1)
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
                        Text(trEnNow("Paylaş", "Share"), maxLines = 1)
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        enabled = isReady,
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            val pfx = if (org.shadow.app.security.StealthStorageConfig.isChameleonBuild) "share" else "piristu"
                            val defaultPng = if (payloadUri.contains("://g/") || payloadUri.contains("://group-join/")) {
                                "${pfx}_group_qr.png"
                            } else {
                                "${pfx}_contact_qr.png"
                            }
                            saveQrPngLauncher.launch(defaultPng)
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(trEnNow("QR PNG", "QR PNG"), fontSize = 12.sp, maxLines = 1)
                    }
                    if (onScanCode != null) {
                        OutlinedButton(
                            onClick = {
                                onDismiss()
                                onScanCode()
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(15.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(trEnNow("QR Tara", "Scan QR"), fontSize = 12.sp, maxLines = 1)
                        }
                    }
                }
                OutlinedButton(
                    enabled = isReady,
                    onClick = {
                        VaultSessionManager.markSystemPickerLaunched()
                        val defaultName = if (payloadUri.contains("://g/") || payloadUri.contains("://group-join/")) {
                            "group_invite.shadowcard"
                        } else {
                            "contact_invite.shadowcard"
                        }
                        saveCardLauncher.launch(defaultName)
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(trEnNow("Çevrimdışı Tam PQ Kart Kaydet (.shadowcard)", "Save Offline Full-PQ Card (.shadowcard)"), fontSize = 12.sp)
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
