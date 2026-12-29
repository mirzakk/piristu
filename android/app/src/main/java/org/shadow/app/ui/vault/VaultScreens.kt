package org.shadow.app.ui.vault

import org.shadow.app.ui.trEnNow

import android.graphics.BitmapFactory
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.Image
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
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.security.ShadowDispatchers
import java.io.ByteArrayOutputStream
import java.io.InputStream
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import org.shadow.app.R
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.security.DeviceThreatReport
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.components.AnimatedPinDot
import org.shadow.app.ui.components.AnimatedSmoothBar
import org.shadow.app.ui.components.ShadowAvatar
import org.shadow.app.ui.components.slideScreenTransform
import org.shadow.app.ui.security.RandomizedSecurePinPad
import org.shadow.app.ui.LocalShadowLang
import org.shadow.app.ui.trEn
import org.shadow.app.ui.trEnLang
import java.util.Arrays

data class OnboardingProfileDraft(
    val displayName: String,
    val bio: String,
    val avatarColorSeed: Int,
    val avatarBytes: ByteArray?,
    val avatarFilename: String?,
    val restoreShdwB64: String? = null,
    val restoreShdwPassphrase: String? = null,
    val restoreRecoveryBundleB64: String? = null,
    val restoreRecoveryShares: List<String> = emptyList(),
)

private class ZeroizablePinBuffer(private val capacity: Int = 64) {
    private val buf = CharArray(capacity)
    var length: Int = 0
        private set

    fun append(ch: Char): Boolean {
        if (length >= capacity) return false
        buf[length++] = ch
        return true
    }

    fun backspace() {
        if (length > 0) {
            length--
            buf[length] = '\u0000'
        }
    }

    fun clear() {
        Arrays.fill(buf, '\u0000')
        length = 0
    }

    fun contentEquals(other: ZeroizablePinBuffer): Boolean {
        if (length != other.length) return false
        var diff = 0
        for (i in 0 until length) {
            diff = diff or (buf[i].code xor other.buf[i].code)
        }
        return diff == 0
    }

    fun copyChars(): CharArray = buf.copyOf(length)

    fun exportAndZeroize(): CharArray {
        val out = buf.copyOf(length)
        clear()
        return out
    }
}

private fun readBoundedStream(stream: InputStream, maxBytes: Int): ByteArray? {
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

private fun quickBioPresets(): List<String> = listOf(
    trEnNow("Müsait", "Available"),
    trEnNow("Meşgul", "Busy"),
    trEnNow("Toplantıda", "In a meeting"),
)
private val AvatarSwatchColors = listOf(
    Color(0xFF0EA5E9),
    Color(0xFF10B981),
    Color(0xFF8B5CF6),
    Color(0xFFF59E0B),
    Color(0xFFEC4899),
    Color(0xFF14B8A6),
)

/**
 * 3-Slot Plausible Deniability (`Real`, `DuressDecoy`, `HiddenSecondary`) + Panic Wipe PIN
 * + Optional Direct `.shdw` Backup Restore Onboarding Wizard (`MIS-06`, `VLN-72` FIXED!).
 */
@Composable
fun OnboardingWizardScreen(
    errorMessage: String?,
    isBusy: Boolean = false,
    onSetupComplete: (
        profile: OnboardingProfileDraft,
        realPin: CharArray,
        duressPin: CharArray?,
        hiddenPin: CharArray?,
        panicPin: CharArray?,
    ) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val lang = LocalShadowLang.current
    var step by remember { mutableIntStateOf(1) }
    var pinPadShuffle by remember { mutableIntStateOf(0) }

    var displayName by remember { mutableStateOf("") }
    var bio by remember { mutableStateOf(trEnNow("Müsait", "Available")) }
    var avatarSeed by remember { mutableIntStateOf(0) }
    var avatarBytes by remember { mutableStateOf<ByteArray?>(null) }
    var avatarFilename by remember { mutableStateOf<String?>(null) }
    var restoreShdwB64 by remember { mutableStateOf<String?>(null) }
    var restoreShdwPass by remember { mutableStateOf("") }
    var showRestoreDialog by remember { mutableStateOf(false) }
    var restoreRecoveryBundleB64 by remember { mutableStateOf<String?>(null) }
    var restoreRecoveryShare1 by remember { mutableStateOf("") }
    var restoreRecoveryShare2 by remember { mutableStateOf("") }
    var showRecoveryDialog by remember { mutableStateOf(false) }

    val avatarBitmap = remember(avatarBytes) {
        avatarBytes?.let { runCatching { BitmapFactory.decodeByteArray(it, 0, it.size) }.getOrNull() }
    }

    val photoPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val raw = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use {
                            readBoundedStream(it, 16 * 1024 * 1024)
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
                    val clean = org.shadow.app.service.IsolatedCdrService.sanitizeInIsolatedSandbox(context, raw, "profil.png")
                    raw.fill(0)
                    if (clean != null && clean.isNotEmpty()) {
                        avatarBytes = clean
                        avatarFilename = "profil.png"
                    } else {
                        android.widget.Toast.makeText(context, trEnNow("Profil görseli CDR taramasından geçemedi", "Profile image failed isolated CDR security check"), android.widget.Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    val backupFilePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val encoded = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use { stream ->
                            val raw = readBoundedStream(stream, 64 * 1024 * 1024) ?: return@use null
                            try {
                                Base64.encodeToString(raw, Base64.NO_WRAP)
                            } finally {
                                raw.fill(0)
                            }
                        }
                    }.getOrNull()
                }
                if (!encoded.isNullOrBlank()) {
                    restoreShdwB64 = encoded
                    showRestoreDialog = true
                } else {
                    android.widget.Toast.makeText(
                        context,
                        trEnNow("Yedek dosyası okunamadı veya çok büyük (maks. 64 MB)", "Backup file could not be read or exceeds 64 MB"),
                        android.widget.Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    val recoveryBundlePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val encoded = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use { stream ->
                            val raw = readBoundedStream(stream, 64 * 1024 * 1024) ?: return@use null
                            try {
                                Base64.encodeToString(raw, Base64.NO_WRAP)
                            } finally {
                                raw.fill(0)
                            }
                        }
                    }.getOrNull()
                }
                if (!encoded.isNullOrBlank()) {
                    restoreRecoveryBundleB64 = encoded
                    showRecoveryDialog = true
                } else {
                    android.widget.Toast.makeText(
                        context,
                        trEnNow("Kurtarma paketi okunamadı.", "Recovery bundle could not be read."),
                        android.widget.Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    // Zero-String-Leak mutable CharArray PIN/Passphrase buffers (up to 64 chars — supports BOTH 6-digit PIN & 12+ char passphrase!)
    val firstPinBuf = remember { ZeroizablePinBuffer(64) }
    val confirmPinBuf = remember { ZeroizablePinBuffer(64) }
    val duressPinBuf = remember { ZeroizablePinBuffer(64) }
    val hiddenPinBuf = remember { ZeroizablePinBuffer(64) }
    val emergencyPinBuf = remember { ZeroizablePinBuffer(64) }
    var firstPinLen by remember { mutableIntStateOf(0) }
    var confirmPinLen by remember { mutableIntStateOf(0) }
    var duressPinLen by remember { mutableIntStateOf(0) }
    var hiddenPinLen by remember { mutableIntStateOf(0) }
    var emergencyPinLen by remember { mutableIntStateOf(0) }
    // User choice #1: BOTH 6+ digit quick numeric PIN AND 12+ char strong alphanumeric passphrase!
    var useStrongPassphraseMode by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            firstPinBuf.clear()
            confirmPinBuf.clear()
            duressPinBuf.clear()
            hiddenPinBuf.clear()
            emergencyPinBuf.clear()
        }
    }

    var confirmingPin by remember { mutableStateOf(false) }
    var localPinError by remember { mutableStateOf<String?>(null) }
    var showExtraPins by remember { mutableStateOf(false) }
    var activeExtraTarget by remember { mutableIntStateOf(0) } // 0 = Duress, 1 = HiddenSecondary, 2 = Panic

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 28.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (step > 1 && !isBusy) {
                    IconButton(onClick = {
                        localPinError = null
                        pinPadShuffle += 1
                        if (step == 2 && confirmingPin) {
                            confirmingPin = false
                            confirmPinBuf.clear()
                            confirmPinLen = 0
                        } else {
                            step -= 1
                        }
                    }) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = trEn("Geri", "Back"))
                    }
                } else {
                    Spacer(modifier = Modifier.width(8.dp))
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = trEn("Adım $step / 3", "Step $step / 3"),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    AnimatedSmoothBar(
                        targetProgress = step / 3f,
                        color = MaterialTheme.colorScheme.primary,
                        trackColor = MaterialTheme.colorScheme.surfaceVariant,
                        height = 6.dp,
                    )
                }
            }

            AnimatedContent(
                targetState = step,
                transitionSpec = slideScreenTransform(forward = true),
                label = "OnboardingStepAnim",
            ) { currentStep ->
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    when (currentStep) {
                        1 -> {
                            Text(
                                text = trEn("Profilinizi Oluşturun", "Create Your Profile"),
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = trEn(
                                    "Telefon numarası veya e-posta gerekmez. Sohbetleriniz otomatik olarak gizli tutulur.",
                                    "No phone number or email required. Your chats stay private automatically."
                                ),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )

                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Box(
                                    modifier = Modifier.clickable {
                                        VaultSessionManager.markSystemPickerLaunched()
                                        photoPicker.launch("image/*")
                                    },
                                    contentAlignment = Alignment.BottomEnd,
                                ) {
                                    ShadowAvatar(
                                        name = displayName.ifBlank { "P" },
                                        size = 96.dp,
                                        bitmap = avatarBitmap,
                                        colorSeed = avatarSeed,
                                    )
                                    Surface(
                                        shape = CircleShape,
                                        color = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(32.dp),
                                    ) {
                                        Box(contentAlignment = Alignment.Center) {
                                            Icon(
                                                imageVector = Icons.Rounded.CameraAlt,
                                                contentDescription = trEn("Fotoğraf seç", "Select photo"),
                                                tint = MaterialTheme.colorScheme.onPrimary,
                                                modifier = Modifier.size(18.dp),
                                            )
                                        }
                                    }
                                }

                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    AvatarSwatchColors.forEachIndexed { idx, color ->
                                        Box(
                                            modifier = Modifier
                                                .size(28.dp)
                                                .clip(CircleShape)
                                                .background(color)
                                                .border(
                                                    width = if (avatarSeed == idx) 2.5.dp else 0.dp,
                                                    color = if (avatarSeed == idx) MaterialTheme.colorScheme.onBackground else Color.Transparent,
                                                    shape = CircleShape,
                                                )
                                                .clickable {
                                                    avatarBytes = null
                                                    avatarSeed = idx
                                                },
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            if (avatarSeed == idx && avatarBytes == null) {
                                                Icon(
                                                    Icons.Rounded.Check,
                                                    contentDescription = null,
                                                    tint = Color.White,
                                                    modifier = Modifier.size(16.dp),
                                                )
                                            }
                                        }
                                    }
                                }
                            }

                            OutlinedTextField(
                                value = displayName,
                                onValueChange = { displayName = it },
                                label = { Text(trEn("Görünen Adınız", "Display Name")) },
                                placeholder = { Text(trEn("Örn. Deniz", "e.g. Alice")) },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )

                            OutlinedTextField(
                                value = bio,
                                onValueChange = { bio = it },
                                label = { Text(trEn("Hakkımda (İsteğe bağlı)", "Bio (Optional)")) },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                quickBioPresets().forEach { preset ->
                                    FilterChip(
                                        selected = bio == preset,
                                        onClick = { bio = preset },
                                        label = { Text(preset, fontSize = 12.sp) },
                                    )
                                }
                            }

                            if (restoreShdwB64 != null) {
                                Text(
                                    text = trEn(
                                        "✓ .shdw yedeği seçildi — kurulum tamamlanınca otomatik geri yüklenecek",
                                        "✓ .shdw backup attached — will restore automatically after PIN setup"
                                    ),
                                    color = MaterialTheme.colorScheme.primary,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            if (restoreRecoveryBundleB64 != null && restoreRecoveryShare1.isNotBlank() && restoreRecoveryShare2.isNotBlank()) {
                                Text(
                                    text = trEn(
                                        "✓ Shamir (2/3) kurtarma paketi ve 2 pay eklendi — PIN kurulumundan sonra geri yüklenecek",
                                        "✓ Shamir (2/3) recovery bundle + 2 shares attached — will restore after PIN setup"
                                    ),
                                    color = MaterialTheme.colorScheme.primary,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }

                            OutlinedButton(
                                onClick = {
                                    VaultSessionManager.markSystemPickerLaunched()
                                    backupFilePicker.launch(arrayOf("*/*"))
                                },
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Icon(Icons.Rounded.Restore, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(trEn("Mevcut .shdw Yedekten Geri Yükle", "Restore From .shdw Backup"))
                            }

                            OutlinedButton(
                                onClick = {
                                    VaultSessionManager.markSystemPickerLaunched()
                                    recoveryBundlePicker.launch(arrayOf("*/*"))
                                },
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Icon(Icons.Rounded.Shield, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(trEn("Shamir (2/3) Paylarla Kurtar", "Recover via Shamir (2/3) Shares"))
                            }

                            Button(
                                onClick = {
                                    pinPadShuffle += 1
                                    step = 2
                                },
                                enabled = displayName.trim().length >= 2 || restoreShdwB64 != null ||
                                    (restoreRecoveryBundleB64 != null && restoreRecoveryShare1.isNotBlank() && restoreRecoveryShare2.isNotBlank()),
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(52.dp),
                            ) {
                                Text(trEn("Devam Et", "Continue"), fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                            }
                        }

                        2 -> {
                            val activeLen = if (confirmingPin) confirmPinLen else firstPinLen
                            val minTarget = if (useStrongPassphraseMode) 12 else 6
                            Text(
                                text = if (confirmingPin) {
                                    if (useStrongPassphraseMode) trEn("Güçlü Parolanızı Doğrulayın", "Confirm Strong Passphrase")
                                    else trEn("PIN Kodunuzu Doğrulayın", "Confirm Your PIN")
                                } else {
                                    trEn("Uygulama Kilidi Oluşturun", "Create App Lock")
                                },
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = if (useStrongPassphraseMode) {
                                    if (confirmingPin) trEn("Aynı 12+ karakterlik parolayı tekrar girin.", "Re-enter the same 12+ character passphrase.")
                                    else trEn("En az 12 karakterli harf+rakam+sembol parolası oluşturun (Maksimum KDF direnci).", "Create a 12+ char alphanumeric+symbol passphrase (Maximum KDF entropy).")
                                } else {
                                    if (confirmingPin) trEn("Aynı 6-16 haneli PIN kodunu tekrar girin.", "Re-enter the same 6–16 digit PIN.")
                                    else trEn("6-16 haneli sayısal PIN veya 12+ karakterli güçlü parola seçebilirsiniz.", "Choose either a 6–16 digit numeric PIN or a 12+ char strong passphrase.")
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )

                            // Lock Mode Switcher: 6-Digit PIN vs 12+ Char Strong Passphrase
                            if (!confirmingPin) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    FilterChip(
                                        selected = !useStrongPassphraseMode,
                                        onClick = {
                                            useStrongPassphraseMode = false
                                            firstPinBuf.clear(); firstPinLen = 0
                                            confirmPinBuf.clear(); confirmPinLen = 0
                                            localPinError = null
                                            pinPadShuffle += 1
                                        },
                                        label = { Text(trEn("6-16 Haneli PIN", "6–16 Digit PIN"), fontSize = 12.sp) },
                                        modifier = Modifier.weight(1f),
                                    )
                                    FilterChip(
                                        selected = useStrongPassphraseMode,
                                        onClick = {
                                            useStrongPassphraseMode = true
                                            firstPinBuf.clear(); firstPinLen = 0
                                            confirmPinBuf.clear(); confirmPinLen = 0
                                            localPinError = null
                                        },
                                        label = { Text(trEn("12+ Güçlü Parola", "12+ Passphrase"), fontSize = 12.sp) },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            }

                            PinDotsRow(length = activeLen, targetLength = minTarget)

                            if (localPinError != null) {
                                Text(
                                    text = localPinError!!,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }

                            if (useStrongPassphraseMode) {
                                Text(
                                    text = "$activeLen / 12+ ${trEn("karakter", "chars")}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (activeLen >= 12) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                org.shadow.app.ui.security.SecureInAppQwertyKeyboard(
                                    actionLabel = if (confirmingPin) trEn("Onayla", "Verify") else trEn("İleri", "Next"),
                                    onChar = { ch ->
                                        localPinError = null
                                        if (!confirmingPin) {
                                            if (firstPinBuf.append(ch)) firstPinLen = firstPinBuf.length
                                        } else {
                                            if (confirmPinBuf.append(ch)) confirmPinLen = confirmPinBuf.length
                                        }
                                    },
                                    onBackspace = {
                                        if (!confirmingPin) {
                                            firstPinBuf.backspace(); firstPinLen = firstPinBuf.length
                                        } else {
                                            confirmPinBuf.backspace(); confirmPinLen = confirmPinBuf.length
                                        }
                                    },
                                    onSend = {
                                        if (!confirmingPin) {
                                            if (firstPinBuf.length < 12) {
                                                localPinError = trEnLang(lang, "Güçlü parola en az 12 karakter olmalıdır.", "Strong passphrase must be at least 12 characters.")
                                            } else {
                                                confirmingPin = true
                                                confirmPinBuf.clear()
                                                confirmPinLen = 0
                                            }
                                        } else {
                                            if (confirmPinBuf.contentEquals(firstPinBuf)) {
                                                confirmPinBuf.clear()
                                                confirmPinLen = 0
                                                step = 3
                                            } else {
                                                localPinError = trEnLang(lang, "Parolalar eşleşmedi, lütfen tekrar deneyin.", "Passphrases did not match. Please try again.")
                                                confirmPinBuf.clear()
                                                confirmPinLen = 0
                                            }
                                        }
                                    },
                                )
                            } else {
                                RandomizedSecurePinPad(
                                    reshuffleKey = pinPadShuffle,
                                    onDigit = { ch ->
                                        localPinError = null
                                        if (!confirmingPin) {
                                            if (firstPinBuf.length < 16 && firstPinBuf.append(ch)) {
                                                firstPinLen = firstPinBuf.length
                                            }
                                        } else {
                                            if (confirmPinBuf.length < 16 && confirmPinBuf.append(ch)) {
                                                confirmPinLen = confirmPinBuf.length
                                            }
                                        }
                                    },
                                    onBackspace = {
                                        if (!confirmingPin) {
                                            firstPinBuf.backspace()
                                            firstPinLen = firstPinBuf.length
                                        } else {
                                            confirmPinBuf.backspace()
                                            confirmPinLen = confirmPinBuf.length
                                        }
                                    },
                                    onClear = {
                                        if (!confirmingPin) {
                                            firstPinBuf.clear()
                                            firstPinLen = 0
                                        } else {
                                            confirmPinBuf.clear()
                                            confirmPinLen = 0
                                        }
                                    },
                                )
                                Button(
                                    onClick = {
                                        if (!confirmingPin) {
                                            if (firstPinBuf.length < 6) {
                                                localPinError = trEnLang(
                                                    lang,
                                                    "PIN en az 6 haneli olmalıdır.",
                                                    "PIN must be at least 6 digits."
                                                )
                                            } else {
                                                confirmingPin = true
                                                confirmPinBuf.clear()
                                                confirmPinLen = 0
                                                pinPadShuffle += 1
                                            }
                                        } else {
                                            if (confirmPinBuf.contentEquals(firstPinBuf)) {
                                                confirmPinBuf.clear()
                                                confirmPinLen = 0
                                                pinPadShuffle += 1
                                                step = 3
                                            } else {
                                                localPinError = trEnLang(
                                                    lang,
                                                    "PIN kodları eşleşmedi, lütfen tekrar deneyin.",
                                                    "PINs did not match. Please try again."
                                                )
                                                confirmPinBuf.clear()
                                                confirmPinLen = 0
                                                pinPadShuffle += 1
                                            }
                                        }
                                    },
                                    enabled = if (!confirmingPin) firstPinLen >= 6 else confirmPinLen >= 6,
                                    shape = RoundedCornerShape(14.dp),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(50.dp),
                                ) {
                                    Text(
                                        text = if (confirmingPin) trEn("PIN'i Doğrula", "Confirm PIN") else trEn("Devam Et", "Continue"),
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 15.sp,
                                    )
                                }
                            }
                        }

                        else -> {
                            Text(
                                text = trEn("Neredeyse Hazırsınız", "Almost Ready"),
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = trEn(
                                    "Mesajlarınız, sesli aramalarınız ve dosyalarınız cihazınızda otomatik olarak uçtan uca korunur.",
                                    "Messages, calls, and files are end-to-end protected automatically on your device."
                                ),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )

                            Card(
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                                shape = RoundedCornerShape(16.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(16.dp),
                                    verticalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { showExtraPins = !showExtraPins },
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                                        ) {
                                            Icon(
                                                Icons.Rounded.Shield,
                                                contentDescription = null,
                                                tint = MaterialTheme.colorScheme.primary,
                                            )
                                            Column {
                                                Text(
                                                    trEn("3-Slot Gizlilik & Acil İmha PIN'leri", "3-Slot Deniability & Panic PINs"),
                                                    fontWeight = FontWeight.SemiBold,
                                                )
                                                Text(
                                                    trEn(
                                                        "Yem Hesap, Gizli 3. Bölme veya Acil Sıfırlama PIN'i ekle",
                                                        "Optional Duress Decoy, Hidden 3rd Compartment, or Panic Wipe PIN"
                                                    ),
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
                                            }
                                        }
                                        Icon(
                                            imageVector = if (showExtraPins) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                            contentDescription = null,
                                        )
                                    }

                                    if (showExtraPins) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            FilterChip(
                                                selected = activeExtraTarget == 0,
                                                onClick = { activeExtraTarget = 0; pinPadShuffle += 1 },
                                                label = { Text(trEn("Yem ($duressPinLen)", "Duress ($duressPinLen)"), fontSize = 11.sp) },
                                            )
                                            FilterChip(
                                                selected = activeExtraTarget == 1,
                                                onClick = { activeExtraTarget = 1; pinPadShuffle += 1 },
                                                label = { Text(trEn("Gizli 3. ($hiddenPinLen)", "Hidden 3rd ($hiddenPinLen)"), fontSize = 11.sp) },
                                            )
                                            FilterChip(
                                                selected = activeExtraTarget == 2,
                                                onClick = { activeExtraTarget = 2; pinPadShuffle += 1 },
                                                label = { Text(trEn("İmha ($emergencyPinLen)", "Panic ($emergencyPinLen)"), fontSize = 11.sp) },
                                            )
                                        }
                                        PinDotsRow(
                                            length = when (activeExtraTarget) {
                                                0 -> duressPinLen
                                                1 -> hiddenPinLen
                                                else -> emergencyPinLen
                                            },
                                            targetLength = 6,
                                        )
                                        RandomizedSecurePinPad(
                                            reshuffleKey = pinPadShuffle,
                                            onDigit = { ch ->
                                                when (activeExtraTarget) {
                                                    0 -> if (duressPinBuf.length < 16) {
                                                        duressPinBuf.append(ch)
                                                        duressPinLen = duressPinBuf.length
                                                    }
                                                    1 -> if (hiddenPinBuf.length < 16) {
                                                        hiddenPinBuf.append(ch)
                                                        hiddenPinLen = hiddenPinBuf.length
                                                    }
                                                    else -> if (emergencyPinBuf.length < 16) {
                                                        emergencyPinBuf.append(ch)
                                                        emergencyPinLen = emergencyPinBuf.length
                                                    }
                                                }
                                            },
                                            onBackspace = {
                                                when (activeExtraTarget) {
                                                    0 -> { duressPinBuf.backspace(); duressPinLen = duressPinBuf.length }
                                                    1 -> { hiddenPinBuf.backspace(); hiddenPinLen = hiddenPinBuf.length }
                                                    else -> { emergencyPinBuf.backspace(); emergencyPinLen = emergencyPinBuf.length }
                                                }
                                            },
                                            onClear = {
                                                when (activeExtraTarget) {
                                                    0 -> { duressPinBuf.clear(); duressPinLen = 0 }
                                                    1 -> { hiddenPinBuf.clear(); hiddenPinLen = 0 }
                                                    else -> { emergencyPinBuf.clear(); emergencyPinLen = 0 }
                                                }
                                            },
                                        )
                                    }
                                }
                            }

                            if (localPinError != null) {
                                Text(
                                    text = localPinError!!,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            if (!errorMessage.isNullOrBlank()) {
                                Text(
                                    text = errorMessage,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }

                            Button(
                                onClick = {
                                    if ((duressPinBuf.length in 1..3) || (hiddenPinBuf.length in 1..3) || (emergencyPinBuf.length in 1..3)) {
                                        localPinError = trEnLang(
                                            lang,
                                            "Ek PIN'ler (Yem / Gizli 3. / İmha) ya boş bırakılmalı ya da en az 4 haneli olmalıdır.",
                                            "Optional PINs (Duress / Hidden 3rd / Panic) must be either empty or at least 4 digits."
                                        )
                                        return@Button
                                    }
                                    val sameDuress = duressPinBuf.length > 0 && duressPinBuf.contentEquals(firstPinBuf)
                                    val sameHidden = hiddenPinBuf.length > 0 && (
                                        hiddenPinBuf.contentEquals(firstPinBuf) ||
                                            (duressPinBuf.length >= 4 && hiddenPinBuf.contentEquals(duressPinBuf))
                                        )
                                    val samePanic = emergencyPinBuf.length > 0 && (
                                        emergencyPinBuf.contentEquals(firstPinBuf) ||
                                            (duressPinBuf.length >= 4 && emergencyPinBuf.contentEquals(duressPinBuf)) ||
                                            (hiddenPinBuf.length >= 4 && emergencyPinBuf.contentEquals(hiddenPinBuf))
                                        )
                                    if (sameDuress || sameHidden || samePanic) {
                                        localPinError = trEnLang(
                                            lang,
                                            "Yem, Gizli 3. ve Acil İmha PIN'leri ana kilit veya birbirleriyle aynı olamaz!",
                                            "Duress, Hidden 3rd, and Panic PINs must be distinct from the main lock and each other!"
                                        )
                                        return@Button
                                    }
                                    localPinError = null

                                    val rChars = firstPinBuf.copyChars()
                                    val dChars = if (duressPinBuf.length >= 4) {
                                        duressPinBuf.copyChars()
                                    } else {
                                        null
                                    }
                                    val hChars = if (hiddenPinBuf.length >= 4) {
                                        hiddenPinBuf.copyChars()
                                    } else {
                                        null
                                    }
                                    val pChars = if (emergencyPinBuf.length >= 4) {
                                        emergencyPinBuf.copyChars()
                                    } else {
                                        null
                                    }
                                    val draft = OnboardingProfileDraft(
                                        displayName = displayName.trim().ifBlank { trEnNow("Kullanıcı", "User") },
                                        bio = bio.trim().ifBlank { trEnNow("Müsait", "Available") },
                                        avatarColorSeed = avatarSeed,
                                        avatarBytes = avatarBytes,
                                        avatarFilename = avatarFilename,
                                        restoreShdwB64 = restoreShdwB64,
                                        restoreShdwPassphrase = restoreShdwPass.takeIf { it.length >= 6 },
                                        restoreRecoveryBundleB64 = restoreRecoveryBundleB64,
                                        restoreRecoveryShares = listOf(restoreRecoveryShare1.trim(), restoreRecoveryShare2.trim()).filter { it.length >= 16 },
                                    )
                                    onSetupComplete(draft, rChars, dChars, hChars, pChars)
                                },
                                enabled = !isBusy && firstPinLen >= 4,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(52.dp),
                            ) {
                                if (isBusy) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(22.dp),
                                        color = MaterialTheme.colorScheme.onPrimary,
                                        strokeWidth = 2.5.dp,
                                    )
                                    Spacer(modifier = Modifier.width(10.dp))
                                    Text(trEn("Şifreli Kasa Hazırlanıyor...", "Preparing Encrypted Vault..."), fontWeight = FontWeight.SemiBold)
                                } else {
                                    Text(trEn("Kurulumu Tamamla", "Complete Setup"), fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showRestoreDialog) {
        AlertDialog(
            onDismissRequest = { showRestoreDialog = false },
            title = { Text(trEn("Yedek Parolası", "Backup Passphrase"), fontWeight = FontWeight.Bold) },
            text = {
                OutlinedTextField(
                    value = restoreShdwPass,
                    onValueChange = { restoreShdwPass = it },
                    label = { Text(trEn(".shdw Parolası (en az 6 karakter)", ".shdw Passphrase (min 6 chars)")) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    onClick = { showRestoreDialog = false },
                    enabled = restoreShdwPass.length >= 6,
                ) { Text(trEn("Onayla", "Confirm")) }
            },
            dismissButton = {
                TextButton(onClick = {
                    restoreShdwB64 = null
                    restoreShdwPass = ""
                    showRestoreDialog = false
                }) { Text(trEn("İptal", "Cancel")) }
            },
        )
    }

    if (showRecoveryDialog) {
        AlertDialog(
            onDismissRequest = { showRecoveryDialog = false },
            title = { Text(trEn("Shamir (2/3) Kurtarma Payları", "Shamir (2/3) Recovery Shares"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = restoreRecoveryShare1,
                        onValueChange = { restoreRecoveryShare1 = it },
                        label = { Text(trEn("1. Shamir Payı (Base64)", "Share #1 (Base64)")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = restoreRecoveryShare2,
                        onValueChange = { restoreRecoveryShare2 = it },
                        label = { Text(trEn("2. Shamir Payı (Base64)", "Share #2 (Base64)")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = { showRecoveryDialog = false },
                    enabled = restoreRecoveryShare1.trim().length >= 16 && restoreRecoveryShare2.trim().length >= 16,
                ) { Text(trEn("Onayla", "Confirm")) }
            },
            dismissButton = {
                TextButton(onClick = {
                    restoreRecoveryBundleB64 = null
                    restoreRecoveryShare1 = ""
                    restoreRecoveryShare2 = ""
                    showRecoveryDialog = false
                }) { Text(trEn("İptal", "Cancel")) }
            },
        )
    }
}

@Composable
fun VaultLockScreen(
    errorMessage: String?,
    isBusy: Boolean = false,
    threatReport: DeviceThreatReport? = null,
    onUnlockAttempt: (pin: CharArray) -> Unit,
    onUnlockWithFido2Attempt: ((pin: CharArray, fido2Secret: ByteArray) -> Unit)? = null,
) {
    val pinBuf = remember { ZeroizablePinBuffer(64) }
    var pinLen by remember { mutableIntStateOf(0) }
    var reshuffleCounter by remember { mutableIntStateOf(0) }
    var passphraseUnlockMode by remember { mutableStateOf(false) }
    var showFido2Factor by remember { mutableStateOf(false) }
    var fido2SecretB64 by remember { mutableStateOf("") }

    DisposableEffect(Unit) {
        onDispose { pinBuf.clear() }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.SpaceBetween,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                // VLN-72 FIX: Display active DeviceSecurityShield threat warnings right on Lock Screen!
                threatReport?.takeIf { it.hasActiveThreat }?.let { rep ->
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(Icons.Rounded.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                            Text(
                                text = buildString {
                                    append(trEn("Güvenlik Uyarısı: ", "Security Warning: "))
                                    if (rep.rootOrTamperDetected) append(trEn("Root/Sistem müdahalesi. ", "Root/tamper. "))
                                    if (rep.selinuxPermissive) append(trEn("SELinux permissive/devre dışı. ", "SELinux permissive/disabled. "))
                                    if (rep.debuggerOrFridaDetected) append(trEn("Debugger/Frida aktif. ", "Debugger/Frida active. "))
                                    if (rep.tracerPidAttached) append(trEn("Süreç izleyici (TracerPid) bağlı. ", "Process tracer attached. "))
                                    if (rep.cellularDowngradeSuspected) append(trEn("2G/GSM düşürme şüphesi. ", "2G/GSM downgrade suspected. "))
                                    if (rep.externalOrVirtualDisplaysActive) append(trEn("Ekran yansıtma aktif. ", "Screen capture active. "))
                                    if (rep.suspiciousAccessibilityServices.isNotEmpty()) append("A11y: ${rep.suspiciousAccessibilityServices.joinToString()}")
                                },
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))
                Surface(
                    shape = RoundedCornerShape(22.dp),
                    color = Color(0xFF090D14),
                    shadowElevation = 6.dp,
                    modifier = Modifier.size(84.dp),
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.ic_piristu_mark),
                        contentDescription = "Piristu",
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize(),
                    )
                }
                Text(
                    text = "Piristu",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = trEn("Sohbetlerinize erişmek için PIN kodunuzu girin", "Enter your PIN to unlock your chats"),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
                Spacer(modifier = Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = !passphraseUnlockMode,
                        onClick = {
                            passphraseUnlockMode = false
                            pinBuf.clear(); pinLen = 0; reshuffleCounter += 1
                            ShadowDebugTrace.ui("VaultLockScreen", "mode_pin")
                        },
                        label = { Text(trEn("6+ Sayısal PIN", "6+ Numeric PIN"), fontSize = 11.sp) },
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = passphraseUnlockMode,
                        onClick = {
                            passphraseUnlockMode = true
                            pinBuf.clear(); pinLen = 0
                            ShadowDebugTrace.ui("VaultLockScreen", "mode_passphrase")
                        },
                        label = { Text(trEn("12+ Parola", "12+ Passphrase"), fontSize = 11.sp) },
                        modifier = Modifier.weight(1f),
                    )
                    if (onUnlockWithFido2Attempt != null) {
                        FilterChip(
                            selected = showFido2Factor,
                            onClick = {
                                showFido2Factor = !showFido2Factor
                                ShadowDebugTrace.ui("VaultLockScreen", "toggle_fido2", "show=$showFido2Factor")
                            },
                            label = { Text("FIDO2", fontSize = 11.sp) },
                        )
                    }
                }
                if (showFido2Factor && onUnlockWithFido2Attempt != null) {
                    OutlinedTextField(
                        value = fido2SecretB64,
                        onValueChange = { fido2SecretB64 = it },
                        label = { Text(trEn("FIDO2 NFC HMAC-Secret (Base64)", "FIDO2 NFC HMAC-Secret (Base64)")) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                PinDotsRow(length = pinLen, targetLength = if (passphraseUnlockMode) 12 else 6)

                if (!errorMessage.isNullOrBlank()) {
                    Text(
                        text = errorMessage,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        textAlign = TextAlign.Center,
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (passphraseUnlockMode) {
                    org.shadow.app.ui.security.SecureInAppQwertyKeyboard(
                        actionLabel = trEn("Aç", "Unlock"),
                        onChar = { ch ->
                            if (!isBusy && pinBuf.append(ch)) pinLen = pinBuf.length
                        },
                        onBackspace = {
                            if (!isBusy) {
                                pinBuf.backspace(); pinLen = pinBuf.length
                            }
                        },
                        onSend = {
                            if (!isBusy && pinLen >= 4) {
                                val chars = pinBuf.exportAndZeroize()
                                pinLen = 0
                                val f2Raw = if (showFido2Factor && fido2SecretB64.isNotBlank()) {
                                    runCatching { Base64.decode(fido2SecretB64.trim(), Base64.DEFAULT) }.getOrNull()
                                } else null
                                fido2SecretB64 = ""
                                if (f2Raw != null && f2Raw.isNotEmpty() && onUnlockWithFido2Attempt != null) {
                                    ShadowDebugTrace.ui("VaultLockScreen", "unlock_submit_fido2")
                                    onUnlockWithFido2Attempt(chars, f2Raw)
                                } else {
                                    ShadowDebugTrace.ui("VaultLockScreen", "unlock_submit")
                                    onUnlockAttempt(chars)
                                }
                            }
                        },
                    )
                } else {
                    RandomizedSecurePinPad(
                        reshuffleKey = reshuffleCounter,
                        onDigit = { ch ->
                            if (!isBusy && pinBuf.length < 16 && pinBuf.append(ch)) {
                                pinLen = pinBuf.length
                            }
                        },
                        onBackspace = {
                            if (!isBusy) {
                                pinBuf.backspace()
                                pinLen = pinBuf.length
                            }
                        },
                        onClear = {
                            if (!isBusy) {
                                pinBuf.clear()
                                pinLen = 0
                                reshuffleCounter += 1
                            }
                        },
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (passphraseUnlockMode && pinLen > 0 && !isBusy) {
                        OutlinedButton(
                            onClick = {
                                pinBuf.clear()
                                pinLen = 0
                                reshuffleCounter += 1
                            },
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .weight(1f)
                                .height(50.dp),
                        ) {
                            Text(trEn("Temizle", "Clear"))
                        }
                    }
                    Button(
                        onClick = {
                            val chars = pinBuf.exportAndZeroize()
                            pinLen = 0
                            reshuffleCounter += 1
                            val f2Raw = if (showFido2Factor && fido2SecretB64.isNotBlank()) {
                                runCatching { Base64.decode(fido2SecretB64.trim(), Base64.DEFAULT) }.getOrNull()
                            } else null
                            fido2SecretB64 = ""
                            if (f2Raw != null && f2Raw.isNotEmpty() && onUnlockWithFido2Attempt != null) {
                                ShadowDebugTrace.ui("VaultLockScreen", "unlock_submit_fido2")
                                onUnlockWithFido2Attempt(chars, f2Raw)
                            } else {
                                ShadowDebugTrace.ui("VaultLockScreen", "unlock_submit")
                                onUnlockAttempt(chars)
                            }
                        },
                        enabled = !isBusy && pinLen >= 4,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .weight(2f)
                            .height(50.dp),
                    ) {
                        if (isBusy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                color = MaterialTheme.colorScheme.onPrimary,
                                strokeWidth = 2.dp,
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(trEn("Açılıyor...", "Unlocking..."), fontWeight = FontWeight.SemiBold)
                        } else {
                            Text(trEn("Kilidi Aç", "Unlock"), fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PinDotsRow(length: Int, targetLength: Int) {
    val visibleCap = 16
    val totalDots = maxOf(targetLength, length).coerceAtMost(visibleCap)
    val overflow = (length - visibleCap).coerceAtLeast(0)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 12.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        for (i in 0 until totalDots) {
            AnimatedPinDot(filled = i < length)
        }
        if (overflow > 0) {
            Text(
                text = "+$overflow",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(start = 6.dp),
            )
        }
    }
}
