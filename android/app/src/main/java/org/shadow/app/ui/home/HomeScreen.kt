package org.shadow.app.ui.home

import org.shadow.app.ui.trEnNow

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.ChatBubbleOutline
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.GroupAdd
import androidx.compose.material.icons.rounded.NotificationsOff
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Unarchive
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.bridge.UiChatFolder
import org.shadow.app.bridge.UiContact
import org.shadow.app.bridge.UiConversation
import org.shadow.app.bridge.UiNetworkHud
import org.shadow.app.bridge.UiSearchHit
import org.shadow.app.ui.components.EmptyStateView
import org.shadow.app.ui.components.ShadowAvatar
import org.shadow.app.ui.components.formatTimeLabel
import org.shadow.app.ui.theme.LocalShadowColors
import org.shadow.app.ui.theme.ShadowColors
import org.shadow.app.ui.trEn

/**
 * Optional Expert Security HUD Banner — ONLY shown when user explicitly turns on
 * `Profil -> Gizlilik ve Güvenlik -> Gelişmiş Güvenlik Görünümü` (default: OFF).
 */
@Composable
fun ParanoiaHudBanner(hud: UiNetworkHud) {
    Surface(
        color = ShadowColors.SurfaceCard,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 7.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = if (hud.nativeConnected) {
                    "🛡️ ${hud.backend} · ${hud.dpiMode}"
                } else {
                    trEnNow("🛡️ Çevrimdışı Güvenli Mod", "🛡️ Offline Safe Mode")
                },
                color = ShadowColors.VerifiedEmerald,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = trEnNow("Gerçek: ${hud.realPackets} · Örtü: ${hud.coverPackets}", "Real: ${hud.realPackets} · Cover: ${hud.coverPackets}"),
                color = ShadowColors.TextMuted,
                fontSize = 11.sp,
            )
        }
    }
}

/**
 * Modern WhatsApp / Signal / Telegram Chats Tab (`Sohbetler`).
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun ChatsTabScreen(
    conversations: List<UiConversation>,
    contacts: List<UiContact>,
    customFolders: List<UiChatFolder>,
    unviewedStoryContactIds: Set<String>,
    searchHits: List<UiSearchHit> = emptyList(),
    onOpenConversation: (UiConversation) -> Unit,
    onOpenSearchHit: (UiConversation, String) -> Unit = { c, _ -> onOpenConversation(c) },
    onSearchQuery: (String) -> Unit,
    onTogglePin: (UiConversation) -> Unit,
    onToggleMute: (UiConversation) -> Unit,
    onToggleArchive: (UiConversation) -> Unit,
    onClearConversation: (UiConversation) -> Unit,
    onDeleteConversation: (UiConversation) -> Unit = {},
    onOpenAddContact: () -> Unit,
    onOpenCreateGroup: () -> Unit,
    onOpenCameraStory: () -> Unit,
) {
    val ext = LocalShadowColors.current
    var searchOpen by remember { mutableStateOf(false) }
    var searchQuery by remember { mutableStateOf("") }
    var selectedFolder by remember { mutableStateOf("all") }
    var showArchived by remember { mutableStateOf(false) }
    var showNewChatSheet by remember { mutableStateOf(false) }
    var contextMenuConv by remember { mutableStateOf<UiConversation?>(null) }

    val favoriteContactIds = remember(contacts) {
        contacts.filter { it.favorite }.map { it.idHex }.toSet()
    }
    val verifiedContactIds = remember(contacts) {
        contacts.filter { it.verification != "Unverified" }.map { it.idHex }.toSet()
    }

    val archivedCount = remember(conversations) { conversations.count { it.archived } }

    val filteredConversations = remember(conversations, searchQuery, selectedFolder, showArchived, customFolders, favoriteContactIds) {
        conversations.filter { conv ->
            val archiveMatch = if (showArchived) conv.archived else !conv.archived
            val queryMatch = searchQuery.isBlank() ||
                conv.title.contains(searchQuery, ignoreCase = true) ||
                conv.lastPreview.contains(searchQuery, ignoreCase = true)
            val folderMatch = when (selectedFolder) {
                "all" -> true
                "unread" -> conv.unreadCount > 0
                "dms" -> !conv.isGroup && !conv.isSavedMessages
                "groups" -> conv.isGroup
                "favorites" -> conv.contactIdHex != null && conv.contactIdHex in favoriteContactIds
                else -> {
                    val custom = customFolders.firstOrNull { it.folderId == selectedFolder }
                    if (custom == null) true
                    else {
                        val kindOk = (custom.includeDms && !conv.isGroup) || (custom.includeGroups && conv.isGroup)
                        val unreadOk = !custom.unreadOnly || conv.unreadCount > 0
                        kindOk && unreadOk
                    }
                }
            }
            archiveMatch && queryMatch && folderMatch
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
                title = {
                    if (searchOpen) {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = {
                                searchQuery = it
                                onSearchQuery(it)
                            },
                            placeholder = { Text(trEnNow("Sohbet veya mesaj ara...", "Search chats or messages...")) },
                            singleLine = true,
                            shape = RoundedCornerShape(24.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        Text(
                            text = if (showArchived) trEnNow("Arşivlenmiş Sohbetler", "Archived Chats") else trEnNow("Sohbetler", "Chats"),
                            fontWeight = FontWeight.Bold,
                        )
                    }
                },
                actions = {
                    if (searchOpen) {
                        IconButton(onClick = {
                            searchOpen = false
                            searchQuery = ""
                            onSearchQuery("")
                        }) {
                            Icon(Icons.Rounded.Close, contentDescription = trEnNow("Aramayı kapat", "Close search"))
                        }
                    } else {
                        IconButton(onClick = onOpenCameraStory) {
                            Icon(Icons.Rounded.CameraAlt, contentDescription = trEnNow("Durum paylaş", "Share status"))
                        }
                        IconButton(onClick = onOpenAddContact) {
                            Icon(Icons.Rounded.QrCodeScanner, contentDescription = trEnNow("QR ile kişi ekle", "Add contact via QR"))
                        }
                        IconButton(onClick = { searchOpen = true }) {
                            Icon(Icons.Rounded.Search, contentDescription = trEnNow("Ara", "Search"))
                        }
                    }
                },
            )
        },
        floatingActionButton = {
            FloatingActionButton(
                onClick = { showNewChatSheet = true },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                shape = CircleShape,
            ) {
                Icon(Icons.Rounded.Add, contentDescription = trEnNow("Yeni sohbet", "New chat"))
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            // Folder filter chips (Telegram / WhatsApp style)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 14.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val builtInFolders = listOf(
                    "all" to trEn("Tümü", "All"),
                    "unread" to trEn("Okunmamış", "Unread"),
                    "dms" to trEn("Kişiler", "Direct"),
                    "groups" to trEn("Gruplar", "Groups"),
                    "favorites" to trEn("Favoriler", "Favorites"),
                )
                builtInFolders.forEach { (id, label) ->
                    FilterChip(
                        selected = selectedFolder == id,
                        onClick = { selectedFolder = id },
                        label = { Text(label) },
                    )
                }
                customFolders.forEach { folder ->
                    FilterChip(
                        selected = selectedFolder == folder.folderId,
                        onClick = { selectedFolder = folder.folderId },
                        label = { Text(folder.title) },
                    )
                }
            }

            // Collapsible Archived row
            if (archivedCount > 0 || showArchived) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .combinedClickable(onClick = { showArchived = !showArchived })
                        .padding(horizontal = 18.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Icon(
                            imageVector = if (showArchived) Icons.Rounded.Unarchive else Icons.Rounded.Archive,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                        )
                        Text(
                            text = if (showArchived) trEnNow("Ana sohbet listesine dön", "Back to main chats") else trEnNow("Arşivlenmiş Sohbetler", "Archived Chats"),
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    if (!showArchived) {
                        Text(
                            text = archivedCount.toString(),
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 13.sp,
                        )
                    }
                }
                HorizontalDivider(color = ext.subtleDivider.copy(alpha = 0.5f))
            }

            // Offline Encrypted Full-Text Search Results Banner
            if (searchQuery.length >= 2 && searchHits.isNotEmpty()) {
                Text(
                    text = trEnNow("Şifreli Mesaj Eşleşmeleri (${searchHits.size})", "Encrypted Message Matches (${searchHits.size})"),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                )
                searchHits.take(6).forEach { hit ->
                    val targetConv = conversations.firstOrNull { it.idHex == hit.conversationIdHex }
                    if (targetConv != null) {
                        ListItem(
                            headlineContent = { Text(targetConv.title, fontWeight = FontWeight.SemiBold) },
                            supportingContent = { Text(trEn("Mesaj eşleşmesi bulundu · Açmak için dokunun", "Message match · Tap to jump")) },
                            leadingContent = { Icon(Icons.Rounded.Search, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                            modifier = Modifier.combinedClickable(onClick = { onOpenSearchHit(targetConv, hit.messageIdHex) }),
                        )
                    }
                }
                HorizontalDivider(color = ext.subtleDivider.copy(alpha = 0.5f))
            }

            if (filteredConversations.isEmpty()) {
                EmptyStateView(
                    icon = Icons.Rounded.ChatBubbleOutline,
                    title = if (searchQuery.isNotBlank()) trEnNow("Eşleşen sohbet bulunamadı", "No matching chats found") else trEnNow("Henüz sohbet yok", "No chats yet"),
                    subtitle = if (searchQuery.isNotBlank()) {
                        trEnNow("Farklı bir kelime deneyebilir veya yeni sohbet başlatabilirsiniz.", "Try a different keyword or start a new chat.")
                    } else {
                        trEnNow("İlk kişinizi QR kod veya davet bağlantısıyla ekleyerek hemen yazışmaya başlayın.", "Add your first contact via QR code or invite link to start messaging.")
                    },
                    actionLabel = if (searchQuery.isBlank()) trEnNow("Kişi Ekle", "Add Contact") else null,
                    onAction = if (searchQuery.isBlank()) onOpenAddContact else null,
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(bottom = 88.dp),
                ) {
                    items(filteredConversations, key = { it.idHex }) { conv ->
                        val hasStory = conv.contactIdHex != null && conv.contactIdHex in unviewedStoryContactIds
                        val isVerified = conv.contactIdHex != null && conv.contactIdHex in verifiedContactIds
                        ConversationRowItem(
                            conv = conv,
                            hasUnviewedStory = hasStory,
                            isVerified = isVerified,
                            onClick = { onOpenConversation(conv) },
                            onLongClick = { contextMenuConv = conv },
                        )
                    }
                }
            }
        }
    }

    // Long-press quick actions bottom sheet
    contextMenuConv?.let { target ->
        ModalBottomSheet(
            onDismissRequest = { contextMenuConv = null },
            sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true),
        ) {
            Column(modifier = Modifier.padding(bottom = 24.dp)) {
                Text(
                    text = target.title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                ListItem(
                    headlineContent = { Text(if (target.pinned) trEnNow("Sabitlemeyi Kaldır", "Unpin") else trEnNow("Üste Sabitle", "Pin to Top")) },
                    leadingContent = { Icon(Icons.Rounded.PushPin, contentDescription = null) },
                    modifier = Modifier.combinedClickable(onClick = {
                        onTogglePin(target)
                        contextMenuConv = null
                    }),
                )
                ListItem(
                    headlineContent = { Text(if (target.muted) trEnNow("Bildirimleri Aç", "Unmute Notifications") else trEnNow("Sessize Al", "Mute")) },
                    leadingContent = {
                        Icon(
                            if (target.muted) Icons.AutoMirrored.Rounded.VolumeUp else Icons.Rounded.NotificationsOff,
                            contentDescription = null,
                        )
                    },
                    modifier = Modifier.combinedClickable(onClick = {
                        onToggleMute(target)
                        contextMenuConv = null
                    }),
                )
                ListItem(
                    headlineContent = { Text(if (target.archived) trEnNow("Arşivden Çıkar", "Unarchive") else trEnNow("Arşivle", "Archive")) },
                    leadingContent = {
                        Icon(
                            if (target.archived) Icons.Rounded.Unarchive else Icons.Rounded.Archive,
                            contentDescription = null,
                        )
                    },
                    modifier = Modifier.combinedClickable(onClick = {
                        onToggleArchive(target)
                        contextMenuConv = null
                    }),
                )
                ListItem(
                    headlineContent = {
                        Text(trEnNow("Sohbet Geçmişini Temizle", "Clear Chat History"), color = MaterialTheme.colorScheme.error)
                    },
                    leadingContent = {
                        Icon(
                            Icons.Rounded.DeleteOutline,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                        )
                    },
                    modifier = Modifier.combinedClickable(onClick = {
                        onClearConversation(target)
                        contextMenuConv = null
                    }),
                )
                if (!target.isSavedMessages) {
                    ListItem(
                        headlineContent = {
                            Text(trEnNow("Sohbeti Sil", "Delete Chat"), color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.SemiBold)
                        },
                        leadingContent = {
                            Icon(
                                Icons.Rounded.DeleteOutline,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                            )
                        },
                        modifier = Modifier.combinedClickable(onClick = {
                            onDeleteConversation(target)
                            contextMenuConv = null
                        }),
                    )
                }
            }
        }
    }

    // New Chat FAB modal sheet
    if (showNewChatSheet) {
        ModalBottomSheet(
            onDismissRequest = { showNewChatSheet = false },
            sheetState = androidx.compose.material3.rememberModalBottomSheetState(skipPartiallyExpanded = true),
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp),
            ) {
                Text(
                    text = trEnNow("Yeni Sohbet", "New Chat"),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Yeni Grup Oluştur", "Create New Group")) },
                    supportingContent = { Text(trEnNow("Arkadaşlarınız veya ekibinizle güvenli grup sohbeti", "Encrypted PQ-MLS group chat with friends or team")) },
                    leadingContent = {
                        Icon(Icons.Rounded.GroupAdd, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    },
                    modifier = Modifier.combinedClickable(onClick = {
                        showNewChatSheet = false
                        onOpenCreateGroup()
                    }),
                )
                ListItem(
                    headlineContent = { Text(trEnNow("Kişi Ekle (QR veya Davet)", "Add Contact (QR or Invite)")) },
                    supportingContent = { Text(trEnNow("QR kod okutun veya tek tıkla davet bağlantısı paylaşın", "Scan a QR code or share a one-tap invite link")) },
                    leadingContent = {
                        Icon(Icons.Rounded.PersonAdd, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    },
                    modifier = Modifier.combinedClickable(onClick = {
                        showNewChatSheet = false
                        onOpenAddContact()
                    }),
                )
                if (contacts.isNotEmpty()) {
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                    Text(
                        text = trEnNow("Kayıtlı Kişiler", "Saved Contacts"),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp),
                    )
                    contacts.filter { !it.blocked }.forEach { contact ->
                        ListItem(
                            headlineContent = { Text(contact.displayName, fontWeight = FontWeight.Medium) },
                            supportingContent = { Text(contact.bio.ifBlank { trEnNow("Müsait", "Available") }, maxLines = 1) },
                            leadingContent = {
                                ShadowAvatar(
                                    name = contact.displayName,
                                    size = 40.dp,
                                    isVerified = contact.verification != "Unverified",
                                )
                            },
                            modifier = Modifier.combinedClickable(onClick = {
                                showNewChatSheet = false
                                val existing = conversations.firstOrNull { it.contactIdHex == contact.idHex }
                                if (existing != null) onOpenConversation(existing)
                            }),
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ConversationRowItem(
    conv: UiConversation,
    hasUnviewedStory: Boolean,
    isVerified: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
) {
    val ext = LocalShadowColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .combinedClickable(onClick = onClick, onLongClick = onLongClick)
            .padding(horizontal = 16.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ShadowAvatar(
            name = conv.title,
            size = 52.dp,
            isSavedMessages = conv.isSavedMessages,
            isGroup = conv.isGroup,
            hasUnviewedStory = hasUnviewedStory,
            isVerified = isVerified,
        )
        Spacer(modifier = Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (conv.isSavedMessages) trEnNow("Kayıtlı Mesajlar", "Saved Messages") else conv.title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = formatTimeLabel(conv.lastActivityUnix),
                    style = MaterialTheme.typography.labelSmall,
                    color = if (conv.unreadCount > 0) ext.unreadBadge else ext.mutedText,
                    fontWeight = if (conv.unreadCount > 0) FontWeight.SemiBold else FontWeight.Normal,
                )
            }
            Spacer(modifier = Modifier.height(3.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val preview = when {
                    !conv.draftText.isNullOrBlank() -> "${trEnNow("Taslak", "Draft")}: ${conv.draftText}"
                    conv.lastPreview.isNotBlank() -> localizeConversationPreview(conv.lastPreview)
                    conv.isSavedMessages -> trEnNow("Kişisel şifreli notlarınız ve dosyalarınız", "Your personal encrypted notes and files")
                    conv.isGroup -> trEnNow("Grup sohbeti", "Group chat")
                    else -> trEnNow("Sohbete başlamak için dokunun", "Tap to start chatting")
                }
                Text(
                    text = preview,
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (!conv.draftText.isNullOrBlank()) MaterialTheme.colorScheme.error else ext.mutedText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    if (conv.muted) {
                        Icon(
                            Icons.Rounded.NotificationsOff,
                            contentDescription = trEnNow("Sessiz", "Muted"),
                            tint = ext.mutedText,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                    if (conv.pinned) {
                        Icon(
                            Icons.Rounded.PushPin,
                            contentDescription = trEnNow("Sabitlendi", "Pinned"),
                            tint = ext.mutedText,
                            modifier = Modifier.size(15.dp),
                        )
                    }
                    if (conv.unreadCount > 0) {
                        Box(
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(ext.unreadBadge)
                                .padding(horizontal = 7.dp, vertical = 2.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = if (conv.unreadCount > 99) "99+" else conv.unreadCount.toString(),
                                color = Color.White,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun localizeConversationPreview(raw: String): String = when {
    raw.startsWith("Anket: ") -> "${trEnNow("Anket", "Poll")}: ${raw.removePrefix("Anket: ")}"
    raw.startsWith("Dosya: ") -> "${trEnNow("Dosya", "File")}: ${raw.removePrefix("Dosya: ")}"
    raw.startsWith("Grup daveti: ") -> "${trEnNow("Grup daveti", "Group invite")}: ${raw.removePrefix("Grup daveti: ")}"
    raw.startsWith("Kişi: ") -> "${trEnNow("Kişi", "Contact")}: ${raw.removePrefix("Kişi: ")}"
    raw.startsWith("Sesli mesaj (") && raw.endsWith(" sn)") ->
        "${trEnNow("Sesli mesaj", "Voice note")} (${raw.removePrefix("Sesli mesaj (").removeSuffix(" sn)")} ${trEnNow("sn", "s")})"
    raw == "Durum güncellendi" -> trEnNow("Durum güncellendi", "Status updated")
    raw == "[Güncelleme]" -> trEnNow("[Güncelleme]", "[Update]")
    else -> raw
}
