package org.shadow.app.ui.stories

import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.ui.input.pointer.pointerInput
import org.shadow.app.ui.trEnNow

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AutoStories
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SmallFloatingActionButton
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
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiSelfProfile
import org.shadow.app.bridge.UiStoryItem
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.service.IsolatedCdrService
import org.shadow.app.ui.components.EmptyStateView
import org.shadow.app.ui.components.ShadowAvatar
import org.shadow.app.ui.components.formatTimeLabel
import org.shadow.app.runBestEffort

private val StoryBgPalettes = listOf(
    listOf(Color(0xFF0EA5E9), Color(0xFF1D4ED8)),
    listOf(Color(0xFF10B981), Color(0xFF047857)),
    listOf(Color(0xFF8B5CF6), Color(0xFF6D28D9)),
    listOf(Color(0xFFF59E0B), Color(0xFFEA580C)),
    listOf(Color(0xFFEC4899), Color(0xFFBE185D)),
    listOf(Color(0xFF1E293B), Color(0xFF0F172A)),
)

/**
 * WhatsApp Status / Signal Stories (`Durum — 24 Saatlik Hikayeler`) Tab & Full-Screen Viewer.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StoriesScreen(
    selfProfile: UiSelfProfile,
    stories: List<UiStoryItem>,
    onPostStory: (text: String, bgPalette: Int, photoBytes: ByteArray?) -> Unit,
    onMarkViewed: (String) -> Unit,
    onDeleteStory: (String) -> Unit,
    onReplyToStoryAuthor: (authorContactIdHex: String, replyText: String) -> Unit,
) {
    val context = LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    var showComposer by remember { mutableStateOf(false) }
    var draftText by remember { mutableStateOf("") }
    var draftPalette by remember { mutableIntStateOf(0) }
    var draftPhotoBytes by remember { mutableStateOf<ByteArray?>(null) }

    var viewerList by remember { mutableStateOf<List<UiStoryItem>>(emptyList()) }
    var viewerIdx by remember { mutableIntStateOf(0) }
    var replyInput by remember { mutableStateOf("") }

    BackHandler(enabled = viewerList.isNotEmpty()) {
        viewerList = emptyList()
    }
    val decodedStoryBitmaps = remember { mutableStateMapOf<String, Bitmap>() }

    DisposableEffect(Unit) {
        onDispose {
            val bmps = decodedStoryBitmaps.values.toList()
            decodedStoryBitmaps.clear()
            bmps.forEach { runBestEffort { if (!it.isRecycled) it.recycle() } }
        }
    }

    val photoPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val raw = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use {
                            readBoundedStoryStream(it, 16 * 1024 * 1024)
                        }
                    }.getOrNull()
                }
                if (raw == null) {
                    android.widget.Toast.makeText(
                        context,
                        trEnNow("Görsel çok büyük (maks. 16 MB)", "Image is too large (max 16 MB)"),
                        android.widget.Toast.LENGTH_SHORT
                    ).show()
                } else if (raw.isNotEmpty()) {
                    val clean = IsolatedCdrService.sanitizeInIsolatedSandbox(context, raw, "story.png")
                    raw.fill(0)
                    if (clean != null && clean.isNotEmpty()) {
                        draftPhotoBytes = clean
                        showComposer = true
                    } else {
                        android.widget.Toast.makeText(context, trEnNow("Görsel CDR taramasından geçemedi", "Image failed isolated CDR security check"), android.widget.Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    LaunchedEffect(viewerList, viewerIdx) {
        val current = viewerList.getOrNull(viewerIdx)
        if (current != null && current.hasMedia && !decodedStoryBitmaps.containsKey(current.storyIdHex)) {
            val bmp = withContext(ShadowDispatchers.CryptoIo) {
                val bytes = ShadowCoreBridge.fetchStoryMediaOnDemand(current.storyIdHex)
                val safeBytes = if (bytes != null) {
                    val clean = IsolatedCdrService.sanitizeInIsolatedSandbox(context, bytes, "story.png")
                    bytes.fill(0)
                    clean
                } else null
                safeBytes?.let {
                    val decoded = runCatching { BitmapFactory.decodeByteArray(it, 0, it.size) }.getOrNull()
                    it.fill(0)
                    decoded
                }
            }
            if (bmp != null) decodedStoryBitmaps[current.storyIdHex] = bmp
        }
    }

    val myStories = remember(stories) { stories.filter { it.isSelf } }
    val peerStoriesByAuthor = remember(stories) {
        stories.filter { !it.isSelf }.groupBy { it.authorContactIdHex ?: it.authorName }
    }
    val recentPeerAuthors = remember(peerStoriesByAuthor) {
        peerStoriesByAuthor.values.filter { list -> list.any { !it.viewed } }
    }
    val viewedPeerAuthors = remember(peerStoriesByAuthor) {
        peerStoriesByAuthor.values.filter { list -> list.all { it.viewed } }
    }

    // Full-screen Story Viewer Overlay
    if (viewerList.isNotEmpty()) {
        val current = viewerList[viewerIdx.coerceIn(0, viewerList.lastIndex)]
        val bg = StoryBgPalettes[Math.floorMod(current.bgPalette, StoryBgPalettes.size)]
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Brush.verticalGradient(bg))
                .padding(18.dp),
        ) {
            Column(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    // Progress indicator bars
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        viewerList.forEachIndexed { i, _ ->
                            LinearProgressIndicator(
                                progress = { if (i <= viewerIdx) 1f else 0.15f },
                                color = Color.White,
                                trackColor = Color.White.copy(alpha = 0.3f),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(3.dp)
                                    .clip(RoundedCornerShape(2.dp)),
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            ShadowAvatar(name = current.authorName, size = 38.dp)
                            Column {
                                Text(
                                    text = if (current.isSelf) trEnNow("Durumum", "My Status") else current.authorName,
                                    color = Color.White,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = formatTimeLabel(current.createdAtUnix).ifBlank { trEnNow("Az önce", "Just now") },
                                    color = Color.White.copy(alpha = 0.8f),
                                    fontSize = 12.sp,
                                )
                            }
                        }
                        Row {
                            if (current.isSelf) {
                                IconButton(onClick = {
                                    onDeleteStory(current.storyIdHex)
                                    viewerList = emptyList()
                                }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = trEnNow("Sil", "Delete"), tint = Color.White)
                                }
                            }
                            IconButton(onClick = { viewerList = emptyList() }) {
                                Icon(Icons.Rounded.Close, contentDescription = trEnNow("Kapat", "Close"), tint = Color.White)
                            }
                        }
                    }
                }

                // Story Content (tap left 1/3 for previous, right 2/3 for next)
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .pointerInput(viewerList, viewerIdx) {
                            detectTapGestures { offset ->
                                if (offset.x < size.width / 3f) {
                                    if (viewerIdx > 0) {
                                        viewerIdx -= 1
                                        onMarkViewed(viewerList[viewerIdx].storyIdHex)
                                    }
                                } else {
                                    if (viewerIdx + 1 < viewerList.size) {
                                        viewerIdx += 1
                                        onMarkViewed(viewerList[viewerIdx].storyIdHex)
                                    } else {
                                        viewerList = emptyList()
                                    }
                                }
                            }
                        },
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.padding(horizontal = 24.dp),
                    ) {
                        if (current.hasMedia) {
                            val bmp = decodedStoryBitmaps[current.storyIdHex]
                            if (bmp != null && !bmp.isRecycled) {
                                Image(
                                    bitmap = bmp.asImageBitmap(),
                                    contentDescription = trEnNow("Durum Fotoğrafı", "Status Photo"),
                                    contentScale = ContentScale.Fit,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(320.dp)
                                        .clip(RoundedCornerShape(18.dp)),
                                )
                            } else {
                                Surface(
                                    shape = RoundedCornerShape(16.dp),
                                    color = Color.White.copy(alpha = 0.16f),
                                ) {
                                    Text(
                                        text = trEnNow("📷 Şifreli Fotoğraf Yükleniyor...", "📷 Loading Encrypted Photo..."),
                                        color = Color.White,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                                    )
                                }
                            }
                        }
                        if (current.text.isNotBlank()) {
                            Text(
                                text = current.text,
                                color = Color.White,
                                fontSize = 26.sp,
                                fontWeight = FontWeight.SemiBold,
                                textAlign = TextAlign.Center,
                                lineHeight = 34.sp,
                            )
                        }
                    }
                }

                // Bottom quick emoji reactions & direct DM reply for peer stories
                if (!current.isSelf && current.authorContactIdHex != null) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceEvenly,
                        ) {
                            listOf("❤️", "🔥", "👏", "😂", "😮").forEach { emoji ->
                                Surface(
                                    shape = CircleShape,
                                    color = Color.Black.copy(alpha = 0.28f),
                                    modifier = Modifier.clickable {
                                        onReplyToStoryAuthor(current.authorContactIdHex, "$emoji ${trEnNow("(Duruma tepki)", "(Reacted to status)")}")
                                        viewerList = emptyList()
                                    },
                                ) {
                                    Text(emoji, fontSize = 22.sp, modifier = Modifier.padding(10.dp))
                                }
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedTextField(
                                value = replyInput,
                                onValueChange = { replyInput = it },
                                placeholder = { Text(trEnNow("Yanıt yaz...", "Write a reply..."), color = Color.White.copy(alpha = 0.7f)) },
                                singleLine = true,
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedTextColor = Color.White,
                                    unfocusedTextColor = Color.White,
                                    cursorColor = Color.White,
                                    focusedBorderColor = Color.White,
                                    unfocusedBorderColor = Color.White.copy(alpha = 0.6f),
                                ),
                                shape = RoundedCornerShape(24.dp),
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(
                                onClick = {
                                    if (replyInput.isNotBlank()) {
                                        onReplyToStoryAuthor(current.authorContactIdHex, replyInput.trim())
                                        replyInput = ""
                                        viewerList = emptyList()
                                    }
                                },
                            ) {
                                Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = trEnNow("Yanıtla", "Reply"), tint = Color.White)
                            }
                        }
                    }
                } else {
                    Text(
                        text = trEnNow("24 saat sonra otomatik olarak silinir", "Automatically disappears after 24 hours"),
                        color = Color.White.copy(alpha = 0.75f),
                        fontSize = 12.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = { Text(trEnNow("Durum", "Status"), fontWeight = FontWeight.Bold) },
            )
        },
        floatingActionButton = {
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                SmallFloatingActionButton(
                    onClick = {
                        draftPhotoBytes = null
                        showComposer = true
                    },
                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                ) {
                    Icon(Icons.Rounded.Edit, contentDescription = trEnNow("Metin durumu", "Text status"))
                }
                FloatingActionButton(
                    onClick = {
                        VaultSessionManager.markSystemPickerLaunched()
                        photoPicker.launch("image/*")
                    },
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                    shape = CircleShape,
                ) {
                    Icon(Icons.Rounded.CameraAlt, contentDescription = trEnNow("Fotoğraflı durum", "Photo status"))
                }
            }
        },
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentPadding = PaddingValues(bottom = 96.dp),
        ) {
            // My Status row
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            if (myStories.isNotEmpty()) {
                                viewerList = myStories
                                viewerIdx = 0
                            } else {
                                showComposer = true
                            }
                        }
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(contentAlignment = Alignment.BottomEnd) {
                        ShadowAvatar(
                            name = selfProfile.displayName,
                            size = 56.dp,
                            hasUnviewedStory = myStories.isNotEmpty(),
                            colorSeed = selfProfile.avatarColorSeed,
                        )
                        if (myStories.isEmpty()) {
                            Surface(
                                shape = CircleShape,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(22.dp),
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        Icons.Rounded.Add,
                                        contentDescription = trEnNow("Ekle", "Add"),
                                        tint = MaterialTheme.colorScheme.onPrimary,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            }
                        }
                    }
                    Spacer(modifier = Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(trEnNow("Durumum", "My Status"), fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyLarge)
                        Text(
                            text = if (myStories.isEmpty()) {
                                trEnNow("Durum güncellemesi eklemek için dokunun", "Tap to add a status update")
                            } else {
                                trEnNow("${myStories.size} aktif paylaşım · 24 saat sonra kaybolur", "${myStories.size} active updates · expires in 24h")
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            if (recentPeerAuthors.isNotEmpty()) {
                item {
                    SectionHeader(trEnNow("Son Güncellemeler", "Recent Updates"))
                }
                items(recentPeerAuthors, key = { it.first().storyIdHex }) { authorStories ->
                    val latest = authorStories.first()
                    StoryRowItem(
                        story = latest,
                        onClick = {
                            onMarkViewed(latest.storyIdHex)
                            viewerList = authorStories
                            viewerIdx = 0
                        },
                    )
                }
            }

            if (viewedPeerAuthors.isNotEmpty()) {
                item {
                    SectionHeader(trEnNow("Görülen Güncellemeler", "Viewed Updates"))
                }
                items(viewedPeerAuthors, key = { it.first().storyIdHex }) { authorStories ->
                    val latest = authorStories.first()
                    StoryRowItem(
                        story = latest,
                        onClick = {
                            viewerList = authorStories
                            viewerIdx = 0
                        },
                    )
                }
            }

            if (recentPeerAuthors.isEmpty() && viewedPeerAuthors.isEmpty()) {
                item {
                    EmptyStateView(
                        icon = Icons.Rounded.AutoStories,
                        title = trEnNow("Henüz kişi durumu yok", "No contact updates yet"),
                        subtitle = trEnNow("Kişileriniz 24 saatlik fotoğraf veya metin durumu paylaştığında burada görünür. Tüm paylaşımlar uçtan uca şifrelidir.", "When contacts share 24-hour photo or text updates they appear here. All updates are end-to-end encrypted."),
                        actionLabel = trEnNow("Durum Paylaş", "Share Status"),
                        onAction = { showComposer = true },
                    )
                }
            }
        }
    }

    if (showComposer) {
        val previewGradient = StoryBgPalettes[draftPalette % StoryBgPalettes.size]
        AlertDialog(
            onDismissRequest = { showComposer = false },
            title = { Text(trEnNow("Yeni Durum Paylaş", "New Status Update"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(120.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(Brush.linearGradient(previewGradient)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = draftText.ifBlank { if (draftPhotoBytes != null) trEnNow("📷 Fotoğraf seçildi", "📷 Photo selected") else trEnNow("Bir şeyler yazın...", "Write something...") },
                            color = Color.White,
                            fontWeight = FontWeight.SemiBold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.padding(14.dp),
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        StoryBgPalettes.forEachIndexed { idx, colors ->
                            Box(
                                modifier = Modifier
                                    .size(30.dp)
                                    .clip(CircleShape)
                                    .background(Brush.linearGradient(colors))
                                    .clickable { draftPalette = idx }
                            )
                        }
                    }
                    OutlinedTextField(
                        value = draftText,
                        onValueChange = { draftText = it },
                        label = { Text(trEnNow("Durum metni veya fotoğraf açıklaması", "Status text or photo caption")) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        if (draftText.isNotBlank() || draftPhotoBytes != null) {
                            onPostStory(draftText.trim(), draftPalette, draftPhotoBytes)
                            draftText = ""
                            draftPhotoBytes = null
                            showComposer = false
                        }
                    },
                ) {
                    Text(trEnNow("Paylaş (24s)", "Share (24h)"))
                }
            },
            dismissButton = {
                TextButton(onClick = { showComposer = false }) { Text(trEnNow("İptal", "Cancel")) }
            },
        )
    }
}

private fun readBoundedStoryStream(stream: InputStream, maxBytes: Int): ByteArray? {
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

@Composable
private fun SectionHeader(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
    )
}

@Composable
private fun StoryRowItem(
    story: UiStoryItem,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ShadowAvatar(
            name = story.authorName,
            size = 52.dp,
            hasUnviewedStory = !story.viewed,
        )
        Spacer(modifier = Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(story.authorName, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyLarge)
            Text(
                text = formatTimeLabel(story.createdAtUnix).ifBlank { trEnNow("Az önce", "Just now") },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
