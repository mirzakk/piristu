package org.shadow.app.ui.calls

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CallEnd
import androidx.compose.material.icons.rounded.CallMade
import androidx.compose.material.icons.rounded.CallMissed
import androidx.compose.material.icons.rounded.CallReceived
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.MicOff
import androidx.compose.material.icons.rounded.RecordVoiceOver
import androidx.compose.material.icons.rounded.VolumeUp
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import org.shadow.app.bridge.UiCallLog
import org.shadow.app.bridge.UiContact
import org.shadow.app.ui.components.EmptyStateView
import org.shadow.app.ui.components.ShadowAvatar
import org.shadow.app.ui.components.formatDurationSecs
import org.shadow.app.ui.components.formatTimeLabel
import org.shadow.app.ui.components.springPressScale
import org.shadow.app.ui.theme.LocalShadowColors

data class ActiveCallUiState(
    val callIdHex: String,
    val peerName: String,
    val sasCode: String,
    val pttMode: Boolean,
    val muted: Boolean,
    val voiceAnonymized: Boolean,
    val speakerOn: Boolean = false,
)

/**
 * Modern WhatsApp / Signal Call History Tab (`Aramalar`).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CallsHistoryScreen(
    callLogs: List<UiCallLog>,
    contacts: List<UiContact>,
    onStartCall: (contactIdHex: String, pttMode: Boolean) -> Unit,
    onClearHistory: () -> Unit,
) {
    val ext = LocalShadowColors.current
    var missedOnly by remember { mutableStateOf(false) }
    var showNewCallPicker by remember { mutableStateOf(false) }
    val contactsById = remember(contacts) { contacts.associateBy { it.idHex } }

    val filtered = remember(callLogs, missedOnly) {
        if (missedOnly) callLogs.filter { it.status == "Missed" || it.status == "Rejected" }
        else callLogs
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = { Text("Aramalar", fontWeight = FontWeight.Bold) },
                actions = {
                    if (callLogs.isNotEmpty()) {
                        IconButton(onClick = onClearHistory) {
                            Icon(Icons.Rounded.DeleteSweep, contentDescription = "Arama geçmişini temizle")
                        }
                    }
                },
            )
        },
        floatingActionButton = {
            FloatingActionButton(
                onClick = { showNewCallPicker = true },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                shape = CircleShape,
            ) {
                Icon(Icons.Rounded.Call, contentDescription = "Yeni sesli arama")
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = !missedOnly,
                    onClick = { missedOnly = false },
                    label = { Text("Tümü") },
                )
                FilterChip(
                    selected = missedOnly,
                    onClick = { missedOnly = true },
                    label = { Text("Cevapsız") },
                )
            }

            if (filtered.isEmpty()) {
                EmptyStateView(
                    icon = Icons.Rounded.Call,
                    title = if (missedOnly) "Cevapsız arama yok" else "Henüz arama geçmişi yok",
                    subtitle = "Kişilerinizle uçtan uca şifreli sesli arama veya bas-konuş telsiz görüşmesi başlatabilirsiniz.",
                    actionLabel = "Yeni Sesli Arama",
                    onAction = { showNewCallPicker = true },
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(bottom = 88.dp),
                ) {
                    items(filtered, key = { it.callIdHex }) { log ->
                        val peerName = contactsById[log.contactIdHex]?.displayName ?: "Bilinmeyen Kişi"
                        val isMissed = log.status == "Missed" || log.status == "Rejected"
                        val dirIcon = when {
                            isMissed -> Icons.Rounded.CallMissed
                            log.outgoing -> Icons.Rounded.CallMade
                            else -> Icons.Rounded.CallReceived
                        }
                        val dirTint = if (isMissed) ext.dangerRed else ext.verifiedGreen

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onStartCall(log.contactIdHex, log.isPtt) }
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            ShadowAvatar(name = peerName, size = 48.dp)
                            Spacer(modifier = Modifier.width(14.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = peerName,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (isMissed) ext.dangerRed else MaterialTheme.colorScheme.onSurface,
                                )
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Icon(dirIcon, contentDescription = null, tint = dirTint, modifier = Modifier.size(15.dp))
                                    val label = buildString {
                                        append(if (log.isPtt) "Telsiz" else "Sesli Arama")
                                        if (log.durationSecs > 0) append(" · ${formatDurationSecs(log.durationSecs)}")
                                        val time = formatTimeLabel(log.startedAtUnix)
                                        if (time.isNotBlank()) append(" · $time")
                                    }
                                    Text(
                                        text = label,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = ext.mutedText,
                                    )
                                }
                            }
                            IconButton(onClick = { onStartCall(log.contactIdHex, log.isPtt) }) {
                                Icon(
                                    Icons.Rounded.Call,
                                    contentDescription = "Geri ara",
                                    tint = MaterialTheme.colorScheme.primary,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showNewCallPicker) {
        ModalBottomSheet(
            onDismissRequest = { showNewCallPicker = false },
            sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp),
            ) {
                Text(
                    text = "Kimi Aramak İstersiniz?",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                val callable = contacts.filter { !it.blocked }
                if (callable.isEmpty()) {
                    Text(
                        text = "Önce Kişiler sekmesinden bir kişi ekleyin.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(20.dp),
                    )
                } else {
                    callable.forEach { contact ->
                        ListItem(
                            headlineContent = { Text(contact.displayName, fontWeight = FontWeight.Medium) },
                            supportingContent = { Text(contact.bio.ifBlank { "Müsait" }) },
                            leadingContent = { ShadowAvatar(name = contact.displayName, size = 42.dp) },
                            trailingContent = {
                                Row {
                                    IconButton(onClick = {
                                        showNewCallPicker = false
                                        onStartCall(contact.idHex, true)
                                    }) {
                                        Icon(Icons.Rounded.RecordVoiceOver, contentDescription = "Telsiz ara")
                                    }
                                    IconButton(onClick = {
                                        showNewCallPicker = false
                                        onStartCall(contact.idHex, false)
                                    }) {
                                        Icon(
                                            Icons.Rounded.Call,
                                            contentDescription = "Sesli ara",
                                            tint = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                }
                            },
                        )
                    }
                }
            }
        }
    }
}

/**
 * Modern Full-Screen Encrypted Live Voice Call & Walkie-Talkie (PTT) Overlay.
 */
@Composable
fun MixnetVoiceCallScreen(
    activeCall: ActiveCallUiState?,
    onToggleMute: () -> Unit,
    onToggleSpeaker: () -> Unit,
    onTogglePttMode: () -> Unit,
    onPttTransmittingChanged: (Boolean) -> Unit = {},
    onToggleAnonymizer: () -> Unit,
    onHangup: () -> Unit,
) {
    if (activeCall == null) return

    var elapsedSecs by remember(activeCall.callIdHex) { mutableLongStateOf(0L) }
    var pttPressed by remember { mutableStateOf(false) }
    var showSecurityCodeDialog by remember { mutableStateOf(false) }

    LaunchedEffect(activeCall.callIdHex) {
        while (true) {
            delay(1000L)
            elapsedSecs += 1L
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(Color(0xFF0F172A), Color(0xFF1E293B), Color(0xFF0B1120))
                )
            )
            .padding(horizontal = 24.dp, vertical = 36.dp),
    ) {
        Column(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.SpaceBetween,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // Top security badge + peer identity
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = Color.White.copy(alpha = 0.10f),
                    modifier = Modifier.clickable { showSecurityCodeDialog = true },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Icon(Icons.Rounded.Lock, contentDescription = null, tint = Color(0xFF34D399), modifier = Modifier.size(15.dp))
                        Text(
                            text = activeCall.sasCode.substringBefore("(").trim().ifEmpty { "🛡️ 🔑 🧭 🦉" },
                            color = Color.White,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }

                Spacer(modifier = Modifier.height(20.dp))
                ShadowAvatar(name = activeCall.peerName, size = 112.dp)
                Text(
                    text = activeCall.peerName,
                    color = Color.White,
                    fontSize = 26.sp,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = if (elapsedSecs < 2L) "Bağlanıyor..." else formatDurationSecs(elapsedSecs),
                    color = Color(0xFF94A3B8),
                    fontSize = 16.sp,
                )
                if (activeCall.voiceAnonymized) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = Color(0xFF10B981).copy(alpha = 0.18f),
                    ) {
                        Text(
                            text = "Ses Gizleyici Açık",
                            color = Color(0xFF34D399),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                        )
                    }
                }
            }

            // Optional Walkie-Talkie PTT button wired live to Rust `setCallPttTransmitting`!
            if (activeCall.pttMode) {
                Button(
                    onClick = {
                        pttPressed = !pttPressed
                        onPttTransmittingChanged(pttPressed)
                    },
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (pttPressed) Color(0xFF10B981) else Color(0xFF0284C7),
                    ),
                    modifier = Modifier.size(116.dp),
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(Icons.Rounded.Mic, contentDescription = null, tint = Color.White, modifier = Modifier.size(32.dp))
                        Text(
                            text = if (pttPressed) "Konuşuyor" else "Bas Konuş",
                            color = Color.White,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }

            // Bottom circular call control deck
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(24.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                ) {
                    CallCircleControl(
                        icon = Icons.Rounded.VolumeUp,
                        label = "Hoparlör",
                        active = activeCall.speakerOn,
                        onClick = onToggleSpeaker,
                    )
                    CallCircleControl(
                        icon = if (activeCall.muted) Icons.Rounded.MicOff else Icons.Rounded.Mic,
                        label = if (activeCall.muted) "Sesi Aç" else "Sessize Al",
                        active = activeCall.muted,
                        onClick = onToggleMute,
                    )
                    CallCircleControl(
                        icon = Icons.Rounded.GraphicEq,
                        label = "Ses Gizle",
                        active = activeCall.voiceAnonymized,
                        onClick = onToggleAnonymizer,
                    )
                    CallCircleControl(
                        icon = Icons.Rounded.RecordVoiceOver,
                        label = "Telsiz",
                        active = activeCall.pttMode,
                        onClick = onTogglePttMode,
                    )
                }

                val hangupSrc = remember { MutableInteractionSource() }
                Box(
                    modifier = Modifier
                        .size(72.dp)
                        .springPressScale(hangupSrc, 0.90f)
                        .clip(CircleShape)
                        .background(Color(0xFFEF4444))
                        .clickable(interactionSource = hangupSrc, indication = null, onClick = onHangup),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.CallEnd,
                        contentDescription = "Çağrıyı Bitir",
                        tint = Color.White,
                        modifier = Modifier.size(34.dp),
                    )
                }
            }
        }
    }

    if (showSecurityCodeDialog) {
        AlertDialog(
            onDismissRequest = { showSecurityCodeDialog = false },
            title = { Text("Arama Güvenlik Kodu", fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    text = "Bu görüşme uçtan uca gizlidir. Karşı tarafla şu 4 sembolün aynı olduğunu sesli olarak teyit edebilirsiniz:\n\n${activeCall.sasCode}",
                    textAlign = TextAlign.Center,
                )
            },
            confirmButton = {
                TextButton(onClick = { showSecurityCodeDialog = false }) { Text("Tamam") }
            },
        )
    }
}

@Composable
private fun CallCircleControl(
    icon: ImageVector,
    label: String,
    active: Boolean,
    onClick: () -> Unit,
) {
    val src = remember { MutableInteractionSource() }
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(
            modifier = Modifier
                .size(56.dp)
                .springPressScale(src, 0.90f)
                .clip(CircleShape)
                .background(if (active) Color.White else Color.White.copy(alpha = 0.14f))
                .clickable(interactionSource = src, indication = null, onClick = onClick),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = if (active) Color(0xFF0F172A) else Color.White,
                modifier = Modifier.size(26.dp),
            )
        }
        Text(text = label, color = Color.White.copy(alpha = 0.85f), fontSize = 11.sp)
    }
}

/**
 * Full-Screen Animated Incoming Call Ringing Overlay (`Kabul Et` / `Reddet`).
 */
@Composable
fun IncomingCallOverlay(
    callerName: String,
    onAccept: () -> Unit,
    onReject: () -> Unit,
) {
    val pulseTransition = rememberInfiniteTransition(label = "incomingRing")
    val pulseScale by pulseTransition.animateFloat(
        initialValue = 1.0f,
        targetValue = 1.12f,
        animationSpec = infiniteRepeatable(
            animation = tween(900),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulseScale",
    )

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(listOf(Color(0xFF0F172A), Color(0xFF1E293B), Color(0xFF0B1120))))
            .padding(horizontal = 28.dp, vertical = 48.dp),
    ) {
        Column(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.SpaceBetween,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Gelen Sesli Arama", color = Color(0xFF34D399), fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                Spacer(modifier = Modifier.height(16.dp))
                Box(
                    modifier = Modifier.graphicsLayer {
                        scaleX = pulseScale
                        scaleY = pulseScale
                    }
                ) {
                    ShadowAvatar(name = callerName, size = 116.dp)
                }
                Text(callerName, color = Color.White, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                Text("Uçtan uca gizli arama", color = Color(0xFF94A3B8), fontSize = 14.sp)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceEvenly,
            ) {
                val rejSrc = remember { MutableInteractionSource() }
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box(
                        modifier = Modifier
                            .size(72.dp)
                            .springPressScale(rejSrc, 0.90f)
                            .clip(CircleShape)
                            .background(Color(0xFFEF4444))
                            .clickable(interactionSource = rejSrc, indication = null, onClick = onReject),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Rounded.CallEnd, contentDescription = "Reddet", tint = Color.White, modifier = Modifier.size(34.dp))
                    }
                    Text("Reddet", color = Color.White, fontSize = 13.sp)
                }

                val accSrc = remember { MutableInteractionSource() }
                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box(
                        modifier = Modifier
                            .size(72.dp)
                            .springPressScale(accSrc, 0.90f)
                            .clip(CircleShape)
                            .background(Color(0xFF10B981))
                            .clickable(interactionSource = accSrc, indication = null, onClick = onAccept),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Rounded.Call, contentDescription = "Kabul Et", tint = Color.White, modifier = Modifier.size(34.dp))
                    }
                    Text("Kabul Et", color = Color.White, fontSize = 13.sp)
                }
            }
        }
    }
}
