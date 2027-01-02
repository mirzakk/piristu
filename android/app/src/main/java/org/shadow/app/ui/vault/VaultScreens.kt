package org.shadow.app.ui.vault

import org.shadow.app.ui.trEnNow

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.hardware.usb.UsbManager
import android.os.Build
import android.util.Base64
import androidx.core.content.edit
import javax.crypto.Cipher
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
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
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
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.hardware.Fido2ExchangeOutcome
import org.shadow.app.hardware.Fido2HardwareTransport
import org.shadow.app.hardware.StoredFido2Credential
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.DeviceThreatReport
import org.shadow.app.security.EncryptedShieldPrefs
import org.shadow.app.security.HardwareKeystore
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.components.AnimatedPinDot
import org.shadow.app.ui.components.AnimatedSmoothBar
import org.shadow.app.ui.components.SecureInternalKeyboard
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
    val restoreShdwUri: android.net.Uri? = null,
    val restoreShdwPassphrase: String? = null,
    val restoreRecoveryBundleB64: String? = null,
    val restoreRecoveryShares: List<String> = emptyList(),
    val slabMib: Long = StealthStorageConfig.defaultSlabMib,
    val usedPassphraseMode: Boolean = true,
)

private const val KEY_PREFER_PASSPHRASE_PAD = "prefer_passphrase_pad"

private class ZeroizablePinBuffer(private val capacity: Int = 128) {
    private val buf = CharArray(capacity)
    var length: Int = 0
        private set

    fun append(ch: Char): Boolean {
        if (length >= capacity) return false
        buf[length++] = ch
        return true
    }

    fun setFromChars(chars: CharArray) {
        clear()
        for (c in chars) {
            if (length >= capacity) break
            buf[length++] = c
        }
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
    onOpenBlindCourier: (() -> Unit)? = null,
    onSetupComplete: (
        profile: OnboardingProfileDraft,
        realPin: CharArray,
        duressPin: CharArray?,
        hiddenPin: CharArray?,
        panicPin: CharArray?,
        fido2Secret: ByteArray?,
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
    var restoreShdwUri by remember { mutableStateOf<android.net.Uri?>(null) }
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
            restoreShdwUri = uri
            restoreShdwB64 = null
            showRestoreDialog = true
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

    // Zero-String-Leak mutable CharArray PIN/Passphrase buffers (up to 128 chars — supports 6-word EFF Diceware & strong passphrases!)
    val firstPinBuf = remember { ZeroizablePinBuffer(128) }
    val confirmPinBuf = remember { ZeroizablePinBuffer(128) }
    val duressPinBuf = remember { ZeroizablePinBuffer(128) }
    val hiddenPinBuf = remember { ZeroizablePinBuffer(128) }
    val emergencyPinBuf = remember { ZeroizablePinBuffer(128) }
    var firstPinLen by remember { mutableIntStateOf(0) }
    var confirmPinLen by remember { mutableIntStateOf(0) }
    var duressPinLen by remember { mutableIntStateOf(0) }
    var hiddenPinLen by remember { mutableIntStateOf(0) }
    var emergencyPinLen by remember { mutableIntStateOf(0) }
    // Phase 3 Policy: 6-Word EFF Diceware / 16+ char Strong Passphrase is the DEFAULT;
    // 6-16 Digit Numeric PIN remains selectable behind an explicit red nation-state warning!
    var useStrongPassphraseMode by remember { mutableStateOf(true) }
    var generatedDicewarePreview by remember { mutableStateOf<String?>(null) }
    var revealGeneratedWords by remember { mutableStateOf(true) }
    var entropyBits by remember { mutableStateOf<Double?>(null) }
    var entropyRating by remember { mutableStateOf<String?>(null) }
    var selectedSlabMib by remember { mutableLongStateOf(StealthStorageConfig.defaultSlabMib) }
    var enrolledFido2Secret by remember { mutableStateOf<ByteArray?>(null) }
    var enrolledFido2Record by remember { mutableStateOf<StoredFido2Credential?>(null) }
    var showFido2EnrollDialog by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            firstPinBuf.clear()
            confirmPinBuf.clear()
            duressPinBuf.clear()
            hiddenPinBuf.clear()
            emergencyPinBuf.clear()
            enrolledFido2Secret?.fill(0)
            enrolledFido2Secret = null
            generatedDicewarePreview = null
        }
    }

    fun refreshEntropyEstimate() {
        if (firstPinBuf.length == 0) {
            entropyBits = null
            entropyRating = null
            return
        }
        val copy = firstPinBuf.copyChars()
        scope.launch {
            val res = withContext(ShadowDispatchers.CryptoIo) {
                val s = String(copy)
                Arrays.fill(copy, '\u0000')
                ShadowCoreBridge.estimatePassphraseEntropy(s)
            }
            val d = res.optJSONObject("data")
            if (d != null) {
                entropyBits = d.optDouble("estimated_bits", 0.0)
                entropyRating = d.optString("tier", "")
            }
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

                            if (restoreShdwUri != null || restoreShdwB64 != null) {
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

                            if (onOpenBlindCourier != null) {
                                OutlinedButton(
                                    onClick = onOpenBlindCourier,
                                    shape = RoundedCornerShape(14.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Icon(Icons.Rounded.QrCode2, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        trEn(
                                            "Online Kör Kurye Modu (Kasa Yok · Pegasus Koruması)",
                                            "Online Blind Courier Mode (Zero-Vault · Anti-Pegasus)"
                                        ),
                                        fontSize = 12.sp,
                                    )
                                }
                            }

                            Button(
                                onClick = {
                                    pinPadShuffle += 1
                                    step = 2
                                },
                                enabled = displayName.trim().length >= 2 || restoreShdwUri != null || restoreShdwB64 != null ||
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
                                    trEn("Kasa Kilidi Oluşturun", "Create Vault Lock")
                                },
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = if (useStrongPassphraseMode) {
                                    if (confirmingPin) trEn("Aynı Diceware / güçlü parolayı dahili Zero-IME klavye ile doğrulayın.", "Re-enter the same Diceware / strong passphrase using the Zero-IME keyboard.")
                                    else trEn("Varsayılan: 6 kelimeli CSPRNG EFF Diceware (~77.5 bit) veya 12+ karakterli güçlü parola. Sistem klavyesi (Gboard) asla açılmaz.", "Default: 6-word CSPRNG EFF Diceware (~77.5 bits) or 12+ char passphrase. System IME (Gboard) is never opened.")
                                } else {
                                    if (confirmingPin) trEn("Aynı 6-16 haneli PIN kodunu tekrar girin.", "Re-enter the same 6–16 digit PIN.")
                                    else trEn("6-16 haneli sayısal PIN veya önerilen 6 kelimeli EFF Diceware parolası seçebilirsiniz.", "Choose a 6–16 digit PIN or the recommended 6-word EFF Diceware passphrase.")
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )

                            // Lock Mode Switcher: Default 6-Word EFF Diceware / Strong Passphrase vs 6-16 Digit PIN
                            if (!confirmingPin) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    FilterChip(
                                        selected = useStrongPassphraseMode,
                                        onClick = {
                                            useStrongPassphraseMode = true
                                            firstPinBuf.clear(); firstPinLen = 0
                                            confirmPinBuf.clear(); confirmPinLen = 0
                                            generatedDicewarePreview = null
                                            entropyBits = null; entropyRating = null
                                            localPinError = null
                                        },
                                        label = { Text(trEn("Diceware / Parola (Önerilen)", "Diceware / Passphrase"), fontSize = 11.sp) },
                                        modifier = Modifier.weight(1.25f),
                                    )
                                    FilterChip(
                                        selected = !useStrongPassphraseMode,
                                        onClick = {
                                            useStrongPassphraseMode = false
                                            firstPinBuf.clear(); firstPinLen = 0
                                            confirmPinBuf.clear(); confirmPinLen = 0
                                            generatedDicewarePreview = null
                                            entropyBits = null; entropyRating = null
                                            localPinError = null
                                            pinPadShuffle += 1
                                        },
                                        label = { Text(trEn("6-16 Haneli PIN", "6–16 Digit PIN"), fontSize = 11.sp) },
                                        modifier = Modifier.weight(0.95f),
                                    )
                                }
                            }

                            // Mandatory Explicit RED Nation-State Warning when user chooses short numeric PIN!
                            if (!useStrongPassphraseMode) {
                                Surface(
                                    color = MaterialTheme.colorScheme.errorContainer,
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            Icon(Icons.Rounded.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                                            Text(
                                                text = trEn(
                                                    "DEVLET SEVİYESİ ÇEVRİMDIŞI KIRMA UYARISI",
                                                    "NATION-STATE OFFLINE CRACKING WARNING"
                                                ),
                                                fontWeight = FontWeight.Bold,
                                                fontSize = 12.sp,
                                                color = MaterialTheme.colorScheme.error,
                                            )
                                        }
                                        Text(
                                            text = trEn(
                                                "6 haneli sayısal PIN (~19.9 bit entropi) cihaz adli olarak ele geçirilirse yüksek hızlı donanımla kırılabilir. En güçlü koruma için 6 kelimeli Diceware (~77.5 bit) kullanın veya 3. adımda harici NFC/USB-C FIDO2 donanım anahtarı eşleştirin!",
                                                "A 6-digit numeric PIN (~19.9 bits) can be cracked offline if your phone is forensically extracted. Use 6-word EFF Diceware (~77.5 bits) or pair an external NFC/USB-C FIDO2 hardware key in Step 3!"
                                            ),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onErrorContainer,
                                        )
                                    }
                                }
                            }

                            // 1-Tap 6-Word EFF Diceware CSPRNG Generator (when in Passphrase mode & not yet confirming)
                            if (useStrongPassphraseMode && !confirmingPin) {
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                                ShadowCoreBridge.generateDicewarePassphrase(6, "-")
                                            }
                                            val phrase = resp.optJSONObject("data")?.optString("passphrase").orEmpty()
                                            if (phrase.isNotBlank()) {
                                                val chars = phrase.toCharArray()
                                                firstPinBuf.setFromChars(chars)
                                                Arrays.fill(chars, '\u0000')
                                                firstPinLen = firstPinBuf.length
                                                generatedDicewarePreview = phrase
                                                revealGeneratedWords = true
                                                entropyBits = resp.optJSONObject("data")?.optDouble("estimated_bits", 77.5)
                                                entropyRating = resp.optJSONObject("data")?.optString("tier", "nation_state_resistant")
                                                localPinError = null
                                            }
                                        }
                                    },
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(trEn("6 Kelimeli EFF Diceware Üret (~77.5 bit)", "Generate 6-Word EFF Diceware (~77.5 bits)"), fontSize = 12.sp)
                                }

                                generatedDicewarePreview?.let { words ->
                                    Surface(
                                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.5f),
                                        shape = RoundedCornerShape(12.dp),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(12.dp),
                                            verticalArrangement = Arrangement.spacedBy(4.dp),
                                        ) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically,
                                            ) {
                                                Text(
                                                    text = trEn("Kağıda Yazın (Bir sonraki adımda silinir):", "Write Down (Cleared on next step):"),
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontWeight = FontWeight.Bold,
                                                    color = MaterialTheme.colorScheme.primary,
                                                )
                                                IconButton(
                                                    onClick = { revealGeneratedWords = !revealGeneratedWords },
                                                    modifier = Modifier.size(28.dp),
                                                ) {
                                                    Icon(
                                                        imageVector = if (revealGeneratedWords) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                        contentDescription = null,
                                                        modifier = Modifier.size(18.dp),
                                                    )
                                                }
                                            }
                                            Text(
                                                text = if (revealGeneratedWords) words else "•".repeat(words.length.coerceAtMost(36)),
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontWeight = FontWeight.Bold,
                                            )
                                        }
                                    }
                                }
                            }

                            PinDotsRow(length = activeLen, targetLength = minTarget)

                            // Live Offline Entropy Telemetry Badge
                            if (!confirmingPin && entropyBits != null && firstPinLen > 0) {
                                val bits = entropyBits ?: 0.0
                                val strong = bits >= 70.0
                                val moderate = bits >= 45.0
                                Text(
                                    text = trEn(
                                        "Tahmini Entropi: ~${String.format(java.util.Locale.US, "%.1f", bits)} bit · ${when { strong -> "Devlet Seviyesi Dirençli ✓"; moderate -> "Orta (Daha uzun parola önerilir)"; else -> "Zayıf — Çevrimdışı Kırma Riski!" }}",
                                        "Estimated Entropy: ~${String.format(java.util.Locale.US, "%.1f", bits)} bits · ${when { strong -> "Nation-State Resistant ✓"; moderate -> "Moderate (Longer recommended)"; else -> "Weak — Offline Cracking Risk!" }}"
                                    ),
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = when {
                                        strong -> MaterialTheme.colorScheme.primary
                                        moderate -> Color(0xFFF59E0B)
                                        else -> MaterialTheme.colorScheme.error
                                    },
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }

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
                                SecureInternalKeyboard(
                                    submitLabel = if (confirmingPin) trEn("Onayla", "Verify") else trEn("İleri", "Next"),
                                    onCharPressed = { ch ->
                                        localPinError = null
                                        if (!confirmingPin) {
                                            generatedDicewarePreview = null
                                            if (firstPinBuf.append(ch)) {
                                                firstPinLen = firstPinBuf.length
                                                refreshEntropyEstimate()
                                            }
                                        } else {
                                            if (confirmPinBuf.append(ch)) confirmPinLen = confirmPinBuf.length
                                        }
                                    },
                                    onBackspace = {
                                        if (!confirmingPin) {
                                            generatedDicewarePreview = null
                                            firstPinBuf.backspace()
                                            firstPinLen = firstPinBuf.length
                                            refreshEntropyEstimate()
                                        } else {
                                            confirmPinBuf.backspace()
                                            confirmPinLen = confirmPinBuf.length
                                        }
                                    },
                                    onClearAll = {
                                        if (!confirmingPin) {
                                            generatedDicewarePreview = null
                                            firstPinBuf.clear()
                                            firstPinLen = 0
                                            entropyBits = null
                                            entropyRating = null
                                        } else {
                                            confirmPinBuf.clear()
                                            confirmPinLen = 0
                                        }
                                    },
                                    onSubmit = {
                                        if (!confirmingPin) {
                                            if (firstPinBuf.length < 12) {
                                                localPinError = trEnLang(lang, "Güçlü parola en az 12 karakter olmalıdır.", "Strong passphrase must be at least 12 characters.")
                                            } else if (generatedDicewarePreview != null) {
                                                generatedDicewarePreview = null
                                                confirmPinBuf.clear()
                                                confirmPinLen = 0
                                                step = 3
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
                                                refreshEntropyEstimate()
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
                                            refreshEntropyEstimate()
                                        } else {
                                            confirmPinBuf.backspace()
                                            confirmPinLen = confirmPinBuf.length
                                        }
                                    },
                                    onClear = {
                                        if (!confirmingPin) {
                                            firstPinBuf.clear()
                                            firstPinLen = 0
                                            entropyBits = null
                                            entropyRating = null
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

                            // Phase 2: Optional FIDO2 NFC / USB-C Hardware Security Key + Stealth Vault Slab Size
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
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    ) {
                                        Icon(Icons.Rounded.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                trEn("FIDO2 Donanım Anahtarı (NFC / USB-C OTG)", "FIDO2 Hardware Security Key (NFC / USB-C)"),
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                            Text(
                                                if (enrolledFido2Record != null) {
                                                    trEn("✓ YubiKey/Nitrokey hmac-secret donanım faktörü bağlandı!", "✓ Hardware hmac-secret factor paired!")
                                                } else {
                                                    trEn("İsteğe bağlı: YubiKey / Nitrokey / SoloKey ile 256-bit donanım kilidi ekleyin.", "Optional: Bind a physical YubiKey / Nitrokey / SoloKey 256-bit hmac-secret.")
                                                },
                                                style = MaterialTheme.typography.bodySmall,
                                                color = if (enrolledFido2Record != null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedButton(
                                            onClick = { showFido2EnrollDialog = true },
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            Text(
                                                if (enrolledFido2Record != null) trEn("Anahtarı Değiştir", "Re-Pair Key")
                                                else trEn("FIDO2 Anahtar Eşleştir", "Pair FIDO2 Key"),
                                                fontSize = 12.sp,
                                            )
                                        }
                                        if (enrolledFido2Record != null) {
                                            TextButton(
                                                onClick = {
                                                    enrolledFido2Secret?.fill(0)
                                                    enrolledFido2Secret = null
                                                    enrolledFido2Record = null
                                                    Fido2HardwareTransport.clearStoredCredential(context)
                                                },
                                            ) { Text(trEn("Kaldır", "Remove"), fontSize = 12.sp) }
                                        }
                                    }

                                    Text(
                                        trEn("Şifreli Kasa Boyutu (Adli Gizlilik Profili)", "Encrypted Vault Container Size"),
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf(16L to "16 MiB", 64L to "64 MiB", 256L to "256 MiB").forEach { (mib, label) ->
                                            FilterChip(
                                                selected = selectedSlabMib == mib,
                                                onClick = { selectedSlabMib = mib },
                                                label = { Text(label, fontSize = 11.sp) },
                                            )
                                        }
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
                                        restoreShdwUri = restoreShdwUri,
                                        restoreShdwPassphrase = restoreShdwPass.takeIf { it.length >= 6 },
                                        restoreRecoveryBundleB64 = restoreRecoveryBundleB64,
                                        restoreRecoveryShares = listOf(restoreRecoveryShare1.trim(), restoreRecoveryShare2.trim()).filter { it.length >= 16 },
                                        slabMib = selectedSlabMib,
                                        usedPassphraseMode = useStrongPassphraseMode,
                                    )
                                    org.shadow.app.security.EncryptedShieldPrefs.putBoolean(
                                        context,
                                        KEY_PREFER_PASSPHRASE_PAD,
                                        useStrongPassphraseMode,
                                    )
                                    val f2Copy = enrolledFido2Secret?.copyOf()
                                    enrolledFido2Secret?.fill(0)
                                    enrolledFido2Secret = null
                                    onSetupComplete(draft, rChars, dChars, hChars, pChars, f2Copy)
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
                    restoreShdwUri = null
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
    if (showFido2EnrollDialog) {
        Fido2HardwareKeyDialog(
            enrollMode = true,
            storedRecord = null,
            onEnrolled = { record, secret32 ->
                Fido2HardwareTransport.saveStoredCredential(context, record)
                enrolledFido2Secret?.fill(0)
                enrolledFido2Secret = secret32
                enrolledFido2Record = record
                showFido2EnrollDialog = false
            },
            onUnlocked = { secret -> secret.fill(0) },
            onDismiss = { showFido2EnrollDialog = false },
        )
    }
}

@Composable
fun VaultLockScreen(
    errorMessage: String?,
    isBusy: Boolean = false,
    threatReport: DeviceThreatReport? = null,
    onOpenBlindCourier: (() -> Unit)? = null,
    onUnlockAttempt: (pin: CharArray) -> Unit,
    onUnlockWithFido2Attempt: ((pin: CharArray, fido2Secret: ByteArray) -> Unit)? = null,
    onUnlockWithAuthCipherAttempt: ((pin: CharArray, authCipher: Cipher, fido2Secret: ByteArray?) -> Unit)? = null,
    onUnlockWithRecoveredPepperAttempt: ((pin: CharArray, recoveredPepper: ByteArray, fido2Secret: ByteArray?) -> Unit)? = null,
) {
    val context = LocalContext.current
    val activity = context as? Activity
    val pinBuf = remember { ZeroizablePinBuffer(128) }
    var pinLen by remember { mutableIntStateOf(0) }
    var reshuffleCounter by remember { mutableIntStateOf(0) }
    var passphraseUnlockMode by remember {
        mutableStateOf(
            org.shadow.app.security.EncryptedShieldPrefs.getBoolean(context, KEY_PREFER_PASSPHRASE_PAD, true)
        )
    }
    val storedFido2 = remember { Fido2HardwareTransport.loadStoredCredential(context) }
    var showFido2Factor by remember { mutableStateOf(storedFido2 != null) }
    var showFido2TapDialog by remember { mutableStateOf(false) }
    var scannedFido2Secret by remember { mutableStateOf<ByteArray?>(null) }
    var fido2SecretB64 by remember { mutableStateOf("") }
    var localBioError by remember { mutableStateOf<String?>(null) }
    var showBioRecoveryDialog by remember { mutableStateOf(false) }
    var pendingRecoveryPin by remember { mutableStateOf<CharArray?>(null) }
    var pendingRecoveryFido2 by remember { mutableStateOf<ByteArray?>(null) }
    var recoveryCodeInput by remember { mutableStateOf("") }
    var recoveryError by remember { mutableStateOf<String?>(null) }
    val usbGraceSecs by DeviceSecurityShield.usbGraceCountdownSecs.collectAsState()
    val authBoundPepperActive = remember { HardwareKeystore.isAuthBoundPepperEnabled(context) }

    DisposableEffect(Unit) {
        onDispose {
            pinBuf.clear()
            scannedFido2Secret?.fill(0)
            scannedFido2Secret = null
            pendingRecoveryPin?.fill('\u0000')
            pendingRecoveryPin = null
            pendingRecoveryFido2?.fill(0)
            pendingRecoveryFido2 = null
        }
    }

    fun submitUnlock() {
        if (isBusy || pinLen < 4) return
        val chars = pinBuf.exportAndZeroize()
        pinLen = 0
        reshuffleCounter += 1
        localBioError = null
        val hwFido = scannedFido2Secret?.copyOf()
        scannedFido2Secret?.fill(0)
        scannedFido2Secret = null
        val f2Raw = hwFido ?: if (showFido2Factor && fido2SecretB64.isNotBlank()) {
            runCatching { Base64.decode(fido2SecretB64.trim(), Base64.DEFAULT) }.getOrNull()
        } else null
        fido2SecretB64 = ""

        if (authBoundPepperActive && activity != null && onUnlockWithAuthCipherAttempt != null) {
            when (val outcome = HardwareKeystore.prepareAuthBoundDecryptOutcome(context)) {
                is org.shadow.app.security.AuthBoundCipherOutcome.Ready -> {
                    HardwareKeystore.authenticateWithStrongBoxBiometric(
                        activity = activity,
                        title = trEnNow("StrongBox Donanım Onayı", "StrongBox Hardware Verification"),
                        subtitle = trEnNow("Kasa donanım anahtarını çözmek için doğrulayın", "Authenticate to unwrap hardware vault pepper"),
                        cancelLabel = trEnNow("İptal", "Cancel"),
                        cipher = outcome.cipher,
                        onAuthenticated = { authedCipher ->
                            onUnlockWithAuthCipherAttempt(chars, authedCipher, f2Raw)
                        },
                        onError = { err ->
                            chars.fill('\u0000')
                            f2Raw?.fill(0)
                            localBioError = err
                        },
                    )
                }
                org.shadow.app.security.AuthBoundCipherOutcome.KeyInvalidatedNeedsRecovery -> {
                    // K3 FIX: Biometric key was invalidated (new fingerprint added) -> open Recovery Code dialog!
                    pendingRecoveryPin?.fill('\u0000')
                    pendingRecoveryFido2?.fill(0)
                    pendingRecoveryPin = chars
                    pendingRecoveryFido2 = f2Raw
                    recoveryCodeInput = ""
                    recoveryError = null
                    showBioRecoveryDialog = true
                }
                org.shadow.app.security.AuthBoundCipherOutcome.Unavailable -> {
                    chars.fill('\u0000')
                    f2Raw?.fill(0)
                    localBioError = trEnNow(
                        "StrongBox biyometrik anahtarına erişilemiyor.",
                        "StrongBox biometric key unavailable."
                    )
                }
            }
            return
        }

        if (f2Raw != null && f2Raw.isNotEmpty() && onUnlockWithFido2Attempt != null) {
            ShadowDebugTrace.ui("VaultLockScreen", "unlock_submit_fido2")
            onUnlockWithFido2Attempt(chars, f2Raw)
        } else {
            ShadowDebugTrace.ui("VaultLockScreen", "unlock_submit")
            onUnlockAttempt(chars)
        }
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
                // K4 FIX: Live USB data-host / FIDO2 10-second verification countdown banner
                usbGraceSecs?.let { secs ->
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
                                text = trEnNow(
                                    "USB veri bağlantısı tespit edildi — $secs sn içinde kasa açılmazsa veya kablo çıkarılmazsa güvenlik imhası tetiklenir.",
                                    "USB data connection detected — security wipe in ${secs}s unless unlocked or unplugged."
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                        }
                    }
                }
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
                                    if (rep.elfTextTampered) append(trEn("Native kod bütünlüğü bozuldu! ", "Native ELF integrity mismatch! "))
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

                Spacer(modifier = Modifier.height(6.dp))
                Surface(
                    shape = RoundedCornerShape(22.dp),
                    color = Color(0xFF090D14),
                    shadowElevation = 6.dp,
                    modifier = Modifier.size(76.dp),
                ) {
                    if (StealthStorageConfig.isChameleonBuild) {
                        Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
                            Icon(
                                imageVector = Icons.Rounded.Lock,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(36.dp),
                            )
                        }
                    } else {
                        Image(
                            painter = painterResource(id = R.drawable.ic_brand_badge),
                            contentDescription = StealthStorageConfig.brandName(),
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize(),
                        )
                    }
                }
                Text(
                    text = StealthStorageConfig.brandName(),
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = if (authBoundPepperActive) {
                        trEn("Parolanızı girin + StrongBox biyometrik onay verin", "Enter passphrase + verify StrongBox biometric")
                    } else {
                        trEn("Kasayı açmak için parolanızı veya PIN kodunuzu girin", "Enter your passphrase or PIN to unlock")
                    },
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
                        selected = passphraseUnlockMode,
                        onClick = {
                            passphraseUnlockMode = true
                            pinBuf.clear(); pinLen = 0
                            ShadowDebugTrace.ui("VaultLockScreen", "mode_passphrase")
                        },
                        label = { Text(trEn("Parola (Zero-IME)", "Passphrase"), fontSize = 11.sp) },
                        modifier = Modifier.weight(1.1f),
                    )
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
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        OutlinedButton(
                            onClick = { showFido2TapDialog = true },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (scannedFido2Secret != null) {
                                    trEn("✓ FIDO2 Donanım Faktörü Okundu (Hazır)", "✓ FIDO2 Hardware Factor Ready")
                                } else {
                                    trEn("NFC / USB-C FIDO2 Anahtar Okut", "Tap NFC / Plug USB-C FIDO2 Key")
                                },
                                fontSize = 12.sp,
                            )
                        }
                    }
                    if (scannedFido2Secret == null) {
                        OutlinedTextField(
                            value = fido2SecretB64,
                            onValueChange = { fido2SecretB64 = it },
                            label = { Text(trEn("veya Manuel FIDO2 HMAC-Secret (Base64)", "or Manual FIDO2 HMAC-Secret (Base64)")) },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                PinDotsRow(length = pinLen, targetLength = if (passphraseUnlockMode) 12 else 6)

                val displayError = localBioError ?: errorMessage
                if (!displayError.isNullOrBlank()) {
                    Text(
                        text = displayError,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        textAlign = TextAlign.Center,
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (passphraseUnlockMode) {
                    SecureInternalKeyboard(
                        submitLabel = trEn("Aç", "Unlock"),
                        onCharPressed = { ch ->
                            if (!isBusy && pinBuf.append(ch)) pinLen = pinBuf.length
                        },
                        onBackspace = {
                            if (!isBusy) {
                                pinBuf.backspace(); pinLen = pinBuf.length
                            }
                        },
                        onClearAll = {
                            if (!isBusy) {
                                pinBuf.clear(); pinLen = 0
                            }
                        },
                        onSubmit = { submitUnlock() },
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
                    Button(
                        onClick = { submitUnlock() },
                        enabled = !isBusy && pinLen >= 4,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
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
                            if (authBoundPepperActive) {
                                Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                            }
                            Text(trEn("Kilidi Aç", "Unlock"), fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                        }
                    }
                }
                if (onOpenBlindCourier != null) {
                    TextButton(
                        onClick = onOpenBlindCourier,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Rounded.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEn("Online Kör Kurye (Kasa Açmadan)", "Online Blind Courier (Vaultless)"), fontSize = 12.sp)
                    }
                }
            }
        }
    }

    // K3 FIX: Biometric Key Invalidation Recovery Dialog (zero data loss after fingerprint re-enrollment!)
    if (showBioRecoveryDialog) {
        AlertDialog(
            onDismissRequest = {
                showBioRecoveryDialog = false
                pendingRecoveryPin?.fill('\u0000')
                pendingRecoveryPin = null
                pendingRecoveryFido2?.fill(0)
                pendingRecoveryFido2 = null
            },
            title = { Text(trEnNow("Biyometrik Anahtar Değişti", "Biometric Key Invalidated"), fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        trEnNow(
                            "Cihazdaki biyometrik kayıt değiştiği için StrongBox anahtarı geçersizleşti. Kasanızı sıfır veri kaybıyla açmak ve yeni biyometriye bağlamak için 130-bit Donanım Kurtarma Kodunuzu girin:",
                            "Biometric enrollment changed and invalidated the StrongBox key. Enter your 130-bit Hardware Recovery Code to re-bind and unlock with zero data loss:"
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    OutlinedTextField(
                        value = recoveryCodeInput,
                        onValueChange = { recoveryCodeInput = it.uppercase() },
                        label = { Text(trEnNow("Donanım Kurtarma Kodu (XXXX-XXXX-...)", "Hardware Recovery Code (XXXX-XXXX-...)")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    recoveryError?.let { err ->
                        Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val codeChars = recoveryCodeInput.trim().toCharArray()
                        recoveryError = null
                        val act = activity
                        val newEncCipher = HardwareKeystore.prepareAuthBoundEncryptCipher()
                        if (act != null && newEncCipher != null) {
                            HardwareKeystore.authenticateWithStrongBoxBiometric(
                                activity = act,
                                title = trEnNow("Yeni Biyometriye Bağla", "Re-bind New Biometric Key"),
                                subtitle = trEnNow("Kurtarılan donanım anahtarını yeni biyometrinize mühürleyin", "Seal recovered pepper under new biometric key"),
                                cancelLabel = trEnNow("İptal", "Cancel"),
                                cipher = newEncCipher,
                                onAuthenticated = { authedEnc ->
                                    val recovered = HardwareKeystore.recoverAndRebindAuthPepper(context, codeChars, authedEnc)
                                    codeChars.fill('\u0000')
                                    if (recovered != null && onUnlockWithRecoveredPepperAttempt != null && pendingRecoveryPin != null) {
                                        val pinCopy = pendingRecoveryPin!!
                                        val f2Copy = pendingRecoveryFido2
                                        pendingRecoveryPin = null
                                        pendingRecoveryFido2 = null
                                        showBioRecoveryDialog = false
                                        onUnlockWithRecoveredPepperAttempt(pinCopy, recovered, f2Copy)
                                    } else {
                                        recovered?.fill(0)
                                        recoveryError = trEnNow("Kurtarma kodu geçersiz!", "Invalid Hardware Recovery Code!")
                                    }
                                },
                                onError = { err ->
                                    codeChars.fill('\u0000')
                                    recoveryError = err
                                },
                            )
                        } else {
                            val recovered = HardwareKeystore.recoverAndRebindAuthPepper(context, codeChars, null)
                            codeChars.fill('\u0000')
                            if (recovered != null && onUnlockWithRecoveredPepperAttempt != null && pendingRecoveryPin != null) {
                                val pinCopy = pendingRecoveryPin!!
                                val f2Copy = pendingRecoveryFido2
                                pendingRecoveryPin = null
                                pendingRecoveryFido2 = null
                                showBioRecoveryDialog = false
                                onUnlockWithRecoveredPepperAttempt(pinCopy, recovered, f2Copy)
                            } else {
                                recovered?.fill(0)
                                recoveryError = trEnNow("Kurtarma kodu geçersiz!", "Invalid Hardware Recovery Code!")
                            }
                        }
                    },
                    enabled = recoveryCodeInput.replace("-", "").trim().length >= 16,
                ) {
                    Text(trEnNow("Kurtar ve Kilidi Aç", "Recover & Unlock"))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showBioRecoveryDialog = false
                        pendingRecoveryPin?.fill('\u0000')
                        pendingRecoveryPin = null
                        pendingRecoveryFido2?.fill(0)
                        pendingRecoveryFido2 = null
                    }
                ) {
                    Text(trEnNow("İptal", "Cancel"))
                }
            },
        )
    }

    if (showFido2TapDialog) {
        Fido2HardwareKeyDialog(
            enrollMode = false,
            storedRecord = storedFido2,
            onEnrolled = { _, sec -> sec.fill(0) },
            onUnlocked = { secret32 ->
                scannedFido2Secret?.fill(0)
                scannedFido2Secret = secret32
                showFido2TapDialog = false
            },
            onDismiss = { showFido2TapDialog = false },
        )
    }
}

@Composable
private fun Fido2HardwareKeyDialog(
    enrollMode: Boolean,
    storedRecord: StoredFido2Credential?,
    onEnrolled: (StoredFido2Credential, ByteArray) -> Unit,
    onUnlocked: (ByteArray) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var fidoPin by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var statusText by remember {
        mutableStateOf(
            trEnNow(
                "YubiKey / Nitrokey / SoloKey anahtarınızı telefonun arkasına (NFC) yaklaştırın veya USB-C ile takın.",
                "Hold your YubiKey / Nitrokey / SoloKey to the back of the phone (NFC) or plug it into USB-C."
            )
        )
    }

    DisposableEffect(enrollMode, storedRecord) {
        Fido2HardwareTransport.activeNfcTagCallback = { tag ->
            if (!busy) {
                busy = true
                statusText = trEnNow("NFC FIDO2 CTAP2 hmac-secret okunuyor...", "Exchanging NFC FIDO2 CTAP2 hmac-secret...")
                scope.launch {
                    val outcome = withContext(ShadowDispatchers.CryptoIo) {
                        Fido2HardwareTransport.exchangeOverNfcTag(
                            tag = tag,
                            enrollMode = enrollMode,
                            storedRecord = storedRecord,
                            fidoPin = fidoPin.takeIf { it.isNotEmpty() },
                        )
                    }
                    busy = false
                    when (outcome) {
                        is Fido2ExchangeOutcome.Enrolled -> onEnrolled(outcome.record, outcome.secret32)
                        is Fido2ExchangeOutcome.Unlocked -> onUnlocked(outcome.secret32)
                        is Fido2ExchangeOutcome.Failure -> statusText = outcome.message
                    }
                }
            }
        }
        onDispose {
            Fido2HardwareTransport.activeNfcTagCallback = null
            ShadowCoreBridge.ctap2Abort()
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = {
            Text(
                text = if (enrollMode) trEn("FIDO2 Donanım Anahtarı Eşleştir", "Pair FIDO2 Hardware Key")
                else trEn("FIDO2 Donanım Anahtarı Doğrula", "Verify FIDO2 Hardware Key"),
                fontWeight = FontWeight.Bold,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(statusText, style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(
                    value = fidoPin,
                    onValueChange = { fidoPin = it },
                    label = { Text(trEn("Anahtar CTAP2 PIN (varsa)", "Security Key CTAP2 PIN (if set)")) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    enabled = !busy,
                    onClick = {
                        val usbDev = Fido2HardwareTransport.findConnectedUsbFidoDevice(context)
                        if (usbDev == null) {
                            statusText = trEnNow("USB-C FIDO2 anahtarı bulunamadı. Anahtarı takıp tekrar deneyin veya NFC kullanın.", "No USB-C FIDO2 key detected. Plug in your key or tap NFC.")
                            return@OutlinedButton
                        }
                        val mgr = context.getSystemService(Context.USB_SERVICE) as? UsbManager
                        if (mgr != null && !mgr.hasPermission(usbDev)) {
                            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                PendingIntent.FLAG_IMMUTABLE
                            } else 0
                            val pi = PendingIntent.getBroadcast(context, 0, Intent("${context.packageName}.USB_FIDO2_PERM"), flags)
                            mgr.requestPermission(usbDev, pi)
                            statusText = trEnNow("USB izni istendi — onayladıktan sonra tekrar dokunun.", "USB permission requested — tap again after approving.")
                            return@OutlinedButton
                        }
                        busy = true
                        statusText = trEnNow("USB-C CTAPHID okunuyor (anahtar düğmesine dokunun)...", "Running USB-C CTAPHID (touch your security key)...")
                        scope.launch {
                            val outcome = withContext(ShadowDispatchers.CryptoIo) {
                                Fido2HardwareTransport.exchangeOverUsbDevice(
                                    context = context,
                                    device = usbDev,
                                    enrollMode = enrollMode,
                                    storedRecord = storedRecord,
                                    fidoPin = fidoPin.takeIf { it.isNotEmpty() },
                                )
                            }
                            busy = false
                            when (outcome) {
                                is Fido2ExchangeOutcome.Enrolled -> {
                                    // K4: Persist enrolled USB FIDO2 (VID, PID, serial) encrypted in k0 for strict 10s CTAP2 grace!
                                    val ser = runCatching { usbDev.serialNumber }.getOrNull().orEmpty()
                                    if (ser.isNotBlank()) {
                                        DeviceSecurityShield.enrollTrustedFido2UsbKey(
                                            context,
                                            usbDev.vendorId,
                                            usbDev.productId,
                                            ser,
                                        )
                                    }
                                    onEnrolled(outcome.record, outcome.secret32)
                                }
                                is Fido2ExchangeOutcome.Unlocked -> onUnlocked(outcome.secret32)
                                is Fido2ExchangeOutcome.Failure -> statusText = outcome.message
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Rounded.Usb, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(trEn("USB-C OTG Anahtarını Oku", "Read USB-C OTG Key"), fontSize = 12.sp)
                }
                if (busy) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp))
                }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy, onClick = onDismiss) { Text(trEn("Kapat", "Close")) }
        },
    )
}

@Composable
private fun PinDotsRow(length: Int, targetLength: Int) {
    // Fixed-height single-line dot row (max 12 dots + non-wrapping "+N" badge) so typing a long
    // 6-word EFF Diceware passphrase (40-60+ chars) NEVER shifts the Zero-IME keyboard vertically!
    val visibleCap = 12
    val totalDots = maxOf(targetLength, length).coerceAtMost(visibleCap)
    val overflow = (length - visibleCap).coerceAtLeast(0)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(44.dp),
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
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(start = 6.dp),
            )
        }
    }
}
