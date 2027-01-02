package org.shadow.app.ui.camouflage

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.rounded.Undo
import androidx.compose.material.icons.rounded.Cancel
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.NotesCamouflageKey
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.ui.theme.LocalShadowColors
import org.shadow.app.ui.trEnNow

private enum class SlotVerifyState {
    PENDING,
    MATCHED,
    MISMATCHED,
}

/**
 * 3-Step Interactive Camouflage Enrollment & Verification Wizard:
 * - Prevents accidental lockout by NEVER switching launcher alias until the user interactively
 *   enrolls their secret unlock key AND verifies it identically 2 more times (3/3 green checks!).
 * - Calculator mode: Opens the REAL interactive Calculator keypad for each of the 3 slots with a
 *   top-corner Save button plus Cancel, Undo, Reset, and Eye-Mask controls. Records exact single-step
 *   or multi-step operations (e.g., `48*12=` or `25+15=*2=`).
 * - Notes mode: Opens the REAL interactive Notes editor (Title + Content) for each of the 3 slots
 *   with a top-corner Save button plus Cancel, Clear, and Eye-Mask controls. Requires exact matching
 *   Title AND Body.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CamouflageSetupWizardDialog(
    targetMode: CamouflageMode,
    onDismiss: () -> Unit,
    onCompleteCalculator: (calcSequence: String, lockAndTestNow: Boolean) -> Unit,
    onCompleteNotes: (notesKey: NotesCamouflageKey, lockAndTestNow: Boolean) -> Unit,
) {
    val ext = LocalShadowColors.current
    val isCalc = targetMode == CamouflageMode.CALCULATOR

    // Calculator 3-slot state
    var calcStep1 by remember { mutableStateOf<String?>(null) }
    var calcStep2State by remember { mutableStateOf(SlotVerifyState.PENDING) }
    var calcStep3State by remember { mutableStateOf(SlotVerifyState.PENDING) }

    // Notes 3-slot state (Title + Body)
    var notesStep1 by remember { mutableStateOf<NotesCamouflageKey?>(null) }
    var notesStep2State by remember { mutableStateOf(SlotVerifyState.PENDING) }
    var notesStep3State by remember { mutableStateOf(SlotVerifyState.PENDING) }

    var activeSlot by remember { mutableStateOf<Int?>(null) } // null = overview, 1/2/3 = interactive recorder
    var revealKeyPreview by remember { mutableStateOf(false) }
    var lockAndTestNow by remember { mutableStateOf(false) }
    var statusNotice by remember { mutableStateOf<String?>(null) }
    var statusIsError by remember { mutableStateOf(false) }

    val step1Done = if (isCalc) calcStep1 != null else notesStep1 != null
    val step2State = if (isCalc) calcStep2State else notesStep2State
    val step3State = if (isCalc) calcStep3State else notesStep3State
    val verifiedCount = (if (step1Done) 1 else 0) +
        (if (step2State == SlotVerifyState.MATCHED) 1 else 0) +
        (if (step3State == SlotVerifyState.MATCHED) 1 else 0)
    val allThreeVerified = step1Done &&
        step2State == SlotVerifyState.MATCHED &&
        step3State == SlotVerifyState.MATCHED

    Dialog(
        onDismissRequest = {
            if (activeSlot != null) {
                activeSlot = null
            } else {
                onDismiss()
            }
        },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = true,
            dismissOnClickOutside = false,
        ),
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
        ) {
            val slot = activeSlot
            if (slot != null) {
                if (isCalc) {
                    CalculatorKeyRecorderView(
                        slotIndex = slot,
                        onCancel = {
                            ShadowDebugTrace.ui("CamouflageSetupWizard", "calc_slot_cancel", "slot=$slot")
                            activeSlot = null
                        },
                        onSave = { recorded ->
                            ShadowDebugTrace.ui("CamouflageSetupWizard", "calc_slot_save", "slot=$slot len=${recorded.length}")
                            when (slot) {
                                1 -> {
                                    calcStep1 = recorded
                                    calcStep2State = SlotVerifyState.PENDING
                                    calcStep3State = SlotVerifyState.PENDING
                                    statusIsError = false
                                    statusNotice = trEnNow(
                                        "1. adım kaydedildi. Şimdi 2. ve 3. adımlarda birebir aynı işlemi doğrulayın.",
                                        "Step 1 recorded. Now repeat the exact same operation in Steps 2 and 3.",
                                    )
                                }
                                2 -> {
                                    if (recorded == calcStep1) {
                                        calcStep2State = SlotVerifyState.MATCHED
                                        statusIsError = false
                                        statusNotice = trEnNow("✓ 2. adım birebir eşleşti!", "✓ Step 2 matched identically!")
                                    } else {
                                        calcStep2State = SlotVerifyState.MISMATCHED
                                        statusIsError = true
                                        statusNotice = trEnNow(
                                            "✗ 2. adım 1. adımla eşleşmedi! Tekrar dokunup aynı işlemi girin.",
                                            "✗ Step 2 did not match Step 1! Tap Step 2 to retry.",
                                        )
                                    }
                                }
                                3 -> {
                                    if (recorded == calcStep1) {
                                        calcStep3State = SlotVerifyState.MATCHED
                                        statusIsError = false
                                        statusNotice = trEnNow("✓ 3. adım birebir eşleşti!", "✓ Step 3 matched identically!")
                                    } else {
                                        calcStep3State = SlotVerifyState.MISMATCHED
                                        statusIsError = true
                                        statusNotice = trEnNow(
                                            "✗ 3. adım 1. adımla eşleşmedi! Tekrar dokunup aynı işlemi girin.",
                                            "✗ Step 3 did not match Step 1! Tap Step 3 to retry.",
                                        )
                                    }
                                }
                            }
                            activeSlot = null
                        },
                    )
                } else {
                    NotesKeyRecorderView(
                        slotIndex = slot,
                        onCancel = {
                            ShadowDebugTrace.ui("CamouflageSetupWizard", "notes_slot_cancel", "slot=$slot")
                            activeSlot = null
                        },
                        onSave = { recordedKey ->
                            ShadowDebugTrace.ui(
                                "CamouflageSetupWizard",
                                "notes_slot_save",
                                "slot=$slot titleLen=${recordedKey.title.length} bodyLen=${recordedKey.body.length}",
                            )
                            when (slot) {
                                1 -> {
                                    notesStep1 = recordedKey
                                    notesStep2State = SlotVerifyState.PENDING
                                    notesStep3State = SlotVerifyState.PENDING
                                    statusIsError = false
                                    statusNotice = trEnNow(
                                        "1. adım kaydedildi. Şimdi 2. ve 3. adımlarda birebir aynı başlık ve içeriği doğrulayın.",
                                        "Step 1 recorded. Now repeat the exact same Title & Content in Steps 2 and 3.",
                                    )
                                }
                                2 -> {
                                    if (recordedKey == notesStep1) {
                                        notesStep2State = SlotVerifyState.MATCHED
                                        statusIsError = false
                                        statusNotice = trEnNow("✓ 2. adım birebir eşleşti!", "✓ Step 2 matched identically!")
                                    } else {
                                        notesStep2State = SlotVerifyState.MISMATCHED
                                        statusIsError = true
                                        statusNotice = trEnNow(
                                            "✗ 2. adım eşleşmedi (başlık ve içerik 1. adımla birebir aynı olmalı)!",
                                            "✗ Step 2 did not match (both Title and Content must match Step 1 exactly)!",
                                        )
                                    }
                                }
                                3 -> {
                                    if (recordedKey == notesStep1) {
                                        notesStep3State = SlotVerifyState.MATCHED
                                        statusIsError = false
                                        statusNotice = trEnNow("✓ 3. adım birebir eşleşti!", "✓ Step 3 matched identically!")
                                    } else {
                                        notesStep3State = SlotVerifyState.MISMATCHED
                                        statusIsError = true
                                        statusNotice = trEnNow(
                                            "✗ 3. adım eşleşmedi (başlık ve içerik 1. adımla birebir aynı olmalı)!",
                                            "✗ Step 3 did not match (both Title and Content must match Step 1 exactly)!",
                                        )
                                    }
                                }
                            }
                            activeSlot = null
                        },
                    )
                }
            } else {
                // OVERVIEW SCREEN: 3 Distinct Verification Slots + Guidance + Enable CTA
                Scaffold(
                    topBar = {
                        TopAppBar(
                            colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                            navigationIcon = {
                                IconButton(onClick = onDismiss) {
                                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = trEnNow("İptal", "Cancel"))
                                }
                            },
                            title = {
                                Text(
                                    text = if (isCalc) {
                                        trEnNow("Hesap Makinesi Kamuflajı", "Calculator Camouflage Setup")
                                    } else {
                                        trEnNow("Not Defteri Kamuflajı", "Notes Camouflage Setup")
                                    },
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 18.sp,
                                )
                            },
                            actions = {
                                if (step1Done) {
                                    TextButton(onClick = {
                                        calcStep1 = null
                                        calcStep2State = SlotVerifyState.PENDING
                                        calcStep3State = SlotVerifyState.PENDING
                                        notesStep1 = null
                                        notesStep2State = SlotVerifyState.PENDING
                                        notesStep3State = SlotVerifyState.PENDING
                                        statusNotice = null
                                        ShadowDebugTrace.ui("CamouflageSetupWizard", "reset_all_slots")
                                    }) {
                                        Text(trEnNow("Sıfırla", "Reset"))
                                    }
                                }
                            },
                        )
                    },
                    bottomBar = {
                        Surface(
                            color = MaterialTheme.colorScheme.background,
                            shadowElevation = 6.dp,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Button(
                                    enabled = allThreeVerified,
                                    onClick = {
                                        ShadowDebugTrace.ui(
                                            "CamouflageSetupWizard",
                                            "activate_camouflage",
                                            "mode=${targetMode.name} lockNow=$lockAndTestNow",
                                        )
                                        if (isCalc) {
                                            calcStep1?.let { onCompleteCalculator(it, lockAndTestNow) }
                                        } else {
                                            notesStep1?.let { onCompleteNotes(it, lockAndTestNow) }
                                        }
                                    },
                                    shape = RoundedCornerShape(14.dp),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(52.dp),
                                ) {
                                    Icon(Icons.Rounded.Check, contentDescription = null)
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = if (allThreeVerified) {
                                            trEnNow("Kamuflajı Kaydet ve Etkinleştir", "Save & Enable Camouflage")
                                        } else {
                                            trEnNow("Önce 3 Adımı Doğrulayın ($verifiedCount/3)", "Verify All 3 Steps First ($verifiedCount/3)")
                                        },
                                        fontWeight = FontWeight.Bold,
                                    )
                                }
                            }
                        }
                    },
                ) { innerPadding ->
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState())
                            .padding(innerPadding)
                            .padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        // How-it-works banner so the user NEVER gets trapped without knowing how to unlock!
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)),
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Icon(Icons.Rounded.Shield, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                    Text(
                                        text = trEnNow("${org.shadow.app.security.StealthStorageConfig.brandName()} Uygulamasına Nasıl Geri Dönülür?", "How to Unlock ${org.shadow.app.security.StealthStorageConfig.brandName()} Later"),
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 14.sp,
                                    )
                                }
                                Text(
                                    text = if (isCalc) {
                                        trEnNow(
                                            "Uygulama ana ekranda Hesap Makinesi olarak gizlenir. Gizli kasayı açmak için Hesap Makinesinde aşağıda belirleyeceğiniz işlemi birebir yapmanız gerekir. Yanlışlıkla kilitli kalmamak için 3 adımda doğrulayın.",
                                            "The app disguises itself as a working Calculator on your home screen. To return to the vault, perform the exact operation you record below. Verify it 3 times so you never lock yourself out.",
                                        )
                                    } else {
                                        trEnNow(
                                            "Uygulama ana ekranda Notlar olarak gizlenir. Gizli kasayı açmak için Notlar içinde belirleyeceğiniz Başlık ve İçerik ile birebir aynı notu kaydetmeniz gerekir (gizli not listeye eklenmez). 3 adımda doğrulayın.",
                                            "The app disguises itself as a working Notes app on your home screen. To return to the vault, save a note with the exact Title and Content you record below (it is never added to the notes list). Verify it 3 times.",
                                        )
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                            }
                        }

                        // Progress Header
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = trEnNow("3 Aşamalı Anahtar Doğrulama", "3-Step Key Verification"),
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 14.sp,
                                )
                                Text(
                                    text = "$verifiedCount / 3",
                                    fontWeight = FontWeight.Bold,
                                    color = if (allThreeVerified) ext.verifiedGreen else MaterialTheme.colorScheme.primary,
                                )
                            }
                            LinearProgressIndicator(
                                progress = { verifiedCount / 3f },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }

                        // Status banner
                        statusNotice?.let { msg ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (statusIsError) {
                                    ext.dangerRed.copy(alpha = 0.14f)
                                } else {
                                    ext.verifiedGreen.copy(alpha = 0.14f)
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = msg,
                                    color = if (statusIsError) ext.dangerRed else ext.verifiedGreen,
                                    fontWeight = FontWeight.SemiBold,
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(12.dp),
                                )
                            }
                        }

                        // Slot 1 Card
                        val slot1Subtitle = when {
                            !step1Done -> if (isCalc) {
                                trEnNow("Hesap makinesini açıp gizli işleminizi kaydedin", "Open Calculator and record your secret operation")
                            } else {
                                trEnNow("Not defterini açıp gizli başlık ve metni kaydedin", "Open Notes editor and record your secret Title & Content")
                            }
                            isCalc -> {
                                val seq = calcStep1.orEmpty()
                                val shown = if (revealKeyPreview) seq else "•".repeat(seq.length)
                                trEnNow("Kaydedildi (${seq.length} tuş): $shown", "Recorded (${seq.length} keys): $shown")
                            }
                            else -> {
                                val k = notesStep1!!
                                if (revealKeyPreview) {
                                    trEnNow("Başlık: ${k.title} · İçerik: ${k.body}", "Title: ${k.title} · Body: ${k.body}")
                                } else {
                                    trEnNow(
                                        "Kaydedildi (Başlık: ${k.title.length} kr · İçerik: ${k.body.length} kr)",
                                        "Recorded (Title: ${k.title.length}c · Body: ${k.body.length}c)",
                                    )
                                }
                            }
                        }
                        VerificationSlotCard(
                            stepNumber = 1,
                            title = if (isCalc) {
                                trEnNow("1. Adım · Gizli İşlemi Belirle", "Step 1 · Record Secret Operation")
                            } else {
                                trEnNow("1. Adım · Gizli Başlık ve Metni Belirle", "Step 1 · Record Secret Title & Content")
                            },
                            subtitle = slot1Subtitle,
                            state = if (step1Done) SlotVerifyState.MATCHED else SlotVerifyState.PENDING,
                            enabled = true,
                            trailingExtra = if (step1Done) {
                                {
                                    IconButton(onClick = { revealKeyPreview = !revealKeyPreview }) {
                                        Icon(
                                            imageVector = if (revealKeyPreview) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                            contentDescription = trEnNow("Anahtarı göster/gizle", "Show or hide key"),
                                        )
                                    }
                                }
                            } else null,
                            onClick = {
                                ShadowDebugTrace.ui("CamouflageSetupWizard", "open_slot", "slot=1 mode=${targetMode.name}")
                                activeSlot = 1
                            },
                        )

                        // Slot 2 Card
                        VerificationSlotCard(
                            stepNumber = 2,
                            title = trEnNow("2. Adım · 1. Doğrulama", "Step 2 · 1st Verification"),
                            subtitle = when (step2State) {
                                SlotVerifyState.MATCHED -> trEnNow("✓ 1. adımla birebir eşleşti", "✓ Matches Step 1 identically")
                                SlotVerifyState.MISMATCHED -> trEnNow("✗ Eşleşmedi — tekrar dokunup birebir aynı girin", "✗ Mismatch — tap to retry identically")
                                SlotVerifyState.PENDING -> if (step1Done) {
                                    trEnNow("Dokunup 1. adımdaki anahtarı birebir tekrarlayın", "Tap to repeat Step 1 identically")
                                } else {
                                    trEnNow("Önce 1. adımı tamamlayın", "Complete Step 1 first")
                                }
                            },
                            state = step2State,
                            enabled = step1Done,
                            onClick = {
                                ShadowDebugTrace.ui("CamouflageSetupWizard", "open_slot", "slot=2 mode=${targetMode.name}")
                                activeSlot = 2
                            },
                        )

                        // Slot 3 Card
                        VerificationSlotCard(
                            stepNumber = 3,
                            title = trEnNow("3. Adım · 2. Doğrulama (Son Onay)", "Step 3 · 2nd Verification (Final)"),
                            subtitle = when (step3State) {
                                SlotVerifyState.MATCHED -> trEnNow("✓ 1. adımla birebir eşleşti", "✓ Matches Step 1 identically")
                                SlotVerifyState.MISMATCHED -> trEnNow("✗ Eşleşmedi — tekrar dokunup birebir aynı girin", "✗ Mismatch — tap to retry identically")
                                SlotVerifyState.PENDING -> if (step1Done) {
                                    trEnNow("Son onay için dokunup birebir tekrarlayın", "Tap to confirm identically one last time")
                                } else {
                                    trEnNow("Önce 1. adımı tamamlayın", "Complete Step 1 first")
                                }
                            },
                            state = step3State,
                            enabled = step1Done,
                            onClick = {
                                ShadowDebugTrace.ui("CamouflageSetupWizard", "open_slot", "slot=3 mode=${targetMode.name}")
                                activeSlot = 3
                            },
                        )

                        HorizontalDivider()

                        // Extra safety UX: Let user choose whether to lock into the decoy immediately!
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = trEnNow("Etkinleştirince şimdi kilitle ve dene", "Lock & test decoy right away"),
                                        fontWeight = FontWeight.Medium,
                                        fontSize = 13.sp,
                                    )
                                    Text(
                                        text = trEnNow(
                                            "Kapalıysa ayarlarda kalırsınız; uygulama kilitlendiğinde kamuflaj devreye girer",
                                            "If off, you stay in settings and camouflage activates next time the app locks",
                                        ),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = ext.mutedText,
                                    )
                                }
                                Switch(
                                    checked = lockAndTestNow,
                                    onCheckedChange = { lockAndTestNow = it },
                                )
                            }
                        }

                        Text(
                            text = trEnNow(
                                "Gizli anahtarınız Android donanım kasasıyla (HardwareKeystore) şifrelenir; diskte düz metin olarak saklanmaz.",
                                "Your secret trigger is encrypted via Android HardwareKeystore and is never stored in plaintext on disk.",
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            color = ext.mutedText,
                        )

                        OutlinedButton(
                            onClick = onDismiss,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(trEnNow("Vazgeç", "Cancel"))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun VerificationSlotCard(
    stepNumber: Int,
    title: String,
    subtitle: String,
    state: SlotVerifyState,
    enabled: Boolean,
    trailingExtra: (@Composable () -> Unit)? = null,
    onClick: () -> Unit,
) {
    val ext = LocalShadowColors.current
    val borderColor = when (state) {
        SlotVerifyState.MATCHED -> ext.verifiedGreen
        SlotVerifyState.MISMATCHED -> ext.dangerRed
        SlotVerifyState.PENDING -> MaterialTheme.colorScheme.outlineVariant
    }
    Card(
        colors = CardDefaults.cardColors(
            containerColor = if (enabled) MaterialTheme.colorScheme.surface else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
        ),
        border = BorderStroke(if (state == SlotVerifyState.PENDING) 1.dp else 1.8.dp, borderColor),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled, onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            when (state) {
                SlotVerifyState.MATCHED -> Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = trEnNow("Adım $stepNumber doğrulandı", "Step $stepNumber verified"),
                    tint = ext.verifiedGreen,
                    modifier = Modifier.size(28.dp),
                )
                SlotVerifyState.MISMATCHED -> Icon(
                    imageVector = Icons.Rounded.Cancel,
                    contentDescription = trEnNow("Adım $stepNumber eşleşmedi", "Step $stepNumber mismatch"),
                    tint = ext.dangerRed,
                    modifier = Modifier.size(28.dp),
                )
                SlotVerifyState.PENDING -> Icon(
                    imageVector = Icons.Rounded.RadioButtonUnchecked,
                    contentDescription = trEnNow("Adım $stepNumber bekliyor", "Step $stepNumber pending"),
                    tint = if (enabled) MaterialTheme.colorScheme.primary else ext.mutedText,
                    modifier = Modifier.size(28.dp),
                )
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = title,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    color = if (enabled) MaterialTheme.colorScheme.onSurface else ext.mutedText,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = when (state) {
                        SlotVerifyState.MATCHED -> ext.verifiedGreen
                        SlotVerifyState.MISMATCHED -> ext.dangerRed
                        SlotVerifyState.PENDING -> ext.mutedText
                    },
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (trailingExtra != null) {
                trailingExtra()
            }
            if (enabled) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                    contentDescription = null,
                    tint = ext.mutedText,
                )
            }
        }
    }
}

/**
 * Interactive Calculator Enrollment/Verification Recorder:
 * Features corner Save + Cancel buttons, plus Undo, Reset, and Eye-Mask controls,
 * above the exact live Calculator keypad.
 */
@Composable
private fun CalculatorKeyRecorderView(
    slotIndex: Int,
    onCancel: () -> Unit,
    onSave: (String) -> Unit,
) {
    val ext = LocalShadowColors.current
    val errText = trEnNow("Hata", "Error")
    var recordedTokens by remember { mutableStateOf<List<String>>(emptyList()) }
    var state by remember { mutableStateOf(CalculatorReplayState()) }
    var maskSequence by remember { mutableStateOf(false) }

    val recordedString = recordedTokens.joinToString("")
    val canSave = recordedString.length >= 4 && recordedString.endsWith("=")

    fun resetAll() {
        recordedTokens = emptyList()
        state = CalculatorReplayState()
    }

    fun undoLastToken() {
        if (recordedTokens.isEmpty()) return
        val nextTokens = recordedTokens.dropLast(1)
        recordedTokens = nextTokens
        state = replayCalculatorTokens(nextTokens, errText)
    }

    fun press(key: String) {
        when (key) {
            "C" -> resetAll()
            "⌫" -> undoLastToken()
            "()" -> {
                val tok = resolveParenthesisToken(state.rawSequence)
                val nextTokens = recordedTokens + tok
                recordedTokens = nextTokens
                state = replayCalculatorTokens(nextTokens, errText)
            }
            else -> {
                val nextTokens = recordedTokens + key
                recordedTokens = nextTokens
                state = replayCalculatorTokens(nextTokens, errText)
            }
        }
    }

    val display = state.display
    val lastExpression = state.lastExpression

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            // Top Corner Action Bar (Cancel | Step Indicator | Save in corner!)
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    TextButton(onClick = onCancel) {
                        Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(trEnNow("İptal", "Cancel"))
                    }
                    Text(
                        text = if (slotIndex == 1) {
                            trEnNow("1/3 · Anahtar Kayıt", "1/3 · Record Key")
                        } else {
                            trEnNow("$slotIndex/3 · Doğrulama", "$slotIndex/3 · Verify")
                        },
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                    )
                    Button(
                        enabled = canSave,
                        onClick = { onSave(recordedString) },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (canSave) ext.verifiedGreen else MaterialTheme.colorScheme.primary,
                            contentColor = Color.White,
                        ),
                    ) {
                        Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(trEnNow("Kaydet", "Save"), fontWeight = FontWeight.Bold)
                    }
                }
            }

            // Extra Controls Strip: Undo, Reset, Mask toggle + Live Recorded Sequence Indicator
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedButton(
                    enabled = recordedTokens.isNotEmpty(),
                    onClick = ::undoLastToken,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.AutoMirrored.Rounded.Undo, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(trEnNow("Geri Al", "Undo"), fontSize = 12.sp)
                }
                OutlinedButton(
                    enabled = recordedTokens.isNotEmpty(),
                    onClick = ::resetAll,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(trEnNow("Sıfırla", "Reset"), fontSize = 12.sp)
                }
                IconButton(onClick = { maskSequence = !maskSequence }) {
                    Icon(
                        imageVector = if (maskSequence) Icons.Rounded.Visibility else Icons.Rounded.VisibilityOff,
                        contentDescription = trEnNow("Gizle/Göster", "Mask/Show"),
                    )
                }
            }

            // Live recorded key sequence badge + clear guidance
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, if (canSave) ext.verifiedGreen else MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = if (recordedString.isEmpty()) {
                            trEnNow("Kayıtlı işlem: (henüz tuşa basılmadı)", "Recorded ops: (no keys pressed yet)")
                        } else {
                            val shown = if (maskSequence) "•".repeat(recordedString.length) else recordedString
                            trEnNow("Kayıtlı işlem: $shown", "Recorded ops: $shown")
                        },
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = if (canSave) {
                            trEnNow(
                                "✓ İşlem hazır (${recordedString.length} tuş) — Sağ üstten Kaydet'e basın.",
                                "✓ Ready (${recordedString.length} keys) — Tap Save in the top-right corner.",
                            )
                        } else {
                            trEnNow(
                                "En az 4 tuşluk işleminizi yapıp '=' tuşuna basın (örn. 48*12= veya 10+5=*2=).",
                                "Enter at least 4 keys ending with '=' (e.g., 48*12= or 10+5=*2=).",
                            )
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = if (canSave) ext.verifiedGreen else ext.mutedText,
                    )
                }
            }
        }

        // Real Calculator Display & Keypad
        Column(modifier = Modifier.fillMaxWidth()) {
            if (lastExpression.isNotBlank()) {
                Text(
                    text = lastExpression,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 16.sp,
                    textAlign = TextAlign.End,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            Text(
                text = display,
                color = MaterialTheme.colorScheme.onBackground,
                fontSize = 38.sp,
                fontWeight = FontWeight.Light,
                textAlign = TextAlign.End,
                maxLines = 2,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 10.dp),
            )
            CalculatorKeypad(onKeyPress = ::press, buttonHeightDp = 52)
        }
    }
}

/**
 * Interactive Notes Enrollment/Verification Recorder (Title + Content):
 * Features corner Save + Cancel buttons, plus Clear and Mask controls,
 * above realistic Notes Title & Body text fields.
 */
@Composable
private fun NotesKeyRecorderView(
    slotIndex: Int,
    onCancel: () -> Unit,
    onSave: (NotesCamouflageKey) -> Unit,
) {
    val ext = LocalShadowColors.current
    var titleDraft by remember { mutableStateOf("") }
    var bodyDraft by remember { mutableStateOf("") }
    var maskFields by remember { mutableStateOf(false) }

    val tTrim = titleDraft.trim()
    val bTrim = bodyDraft.trim()
    val canSave = tTrim.length >= 2 && bTrim.length >= 2
    val visTransform = if (maskFields) PasswordVisualTransformation() else VisualTransformation.None

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Top Corner Action Bar (Cancel | Step Indicator | Save in corner!)
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                TextButton(onClick = onCancel) {
                    Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(trEnNow("İptal", "Cancel"))
                }
                Text(
                    text = if (slotIndex == 1) {
                        trEnNow("1/3 · Not Anahtarı", "1/3 · Record Note")
                    } else {
                        trEnNow("$slotIndex/3 · Doğrulama", "$slotIndex/3 · Verify")
                    },
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp,
                )
                Button(
                    enabled = canSave,
                    onClick = { onSave(NotesCamouflageKey(tTrim, bTrim)) },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (canSave) ext.verifiedGreen else MaterialTheme.colorScheme.primary,
                        contentColor = Color.White,
                    ),
                ) {
                    Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(trEnNow("Kaydet", "Save"), fontWeight = FontWeight.Bold)
                }
            }
        }

        // Extra Controls Strip: Clear + Eye Mask toggle
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedButton(
                enabled = titleDraft.isNotEmpty() || bodyDraft.isNotEmpty(),
                onClick = {
                    titleDraft = ""
                    bodyDraft = ""
                },
                modifier = Modifier.weight(1f),
            ) {
                Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text(trEnNow("Temizle", "Clear"), fontSize = 12.sp)
            }
            OutlinedButton(
                onClick = { maskFields = !maskFields },
                modifier = Modifier.weight(1f),
            ) {
                Icon(
                    imageVector = if (maskFields) Icons.Rounded.Visibility else Icons.Rounded.VisibilityOff,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(if (maskFields) trEnNow("Göster", "Show") else trEnNow("Gizle", "Mask"), fontSize = 12.sp)
            }
        }

        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, if (canSave) ext.verifiedGreen else MaterialTheme.colorScheme.outlineVariant),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = if (canSave) {
                    trEnNow(
                        "✓ Başlık (${tTrim.length}) ve İçerik (${bTrim.length}) hazır — Sağ üstten Kaydet'e basın.",
                        "✓ Title (${tTrim.length}) & Content (${bTrim.length}) ready — Tap Save in the top-right corner.",
                    )
                } else {
                    trEnNow(
                        "Not defterinde hem Başlık hem de Metin İçeriği birebir aynı yazıldığında kasa açılır (en az 2'şer karakter, büyük/küçük harf duyarlı).",
                        "The vault opens only when BOTH Title and Content match identically (min 2 chars each, case-sensitive).",
                    )
                },
                style = MaterialTheme.typography.labelSmall,
                color = if (canSave) ext.verifiedGreen else ext.mutedText,
                modifier = Modifier.padding(10.dp),
            )
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedTextField(
                    value = titleDraft,
                    onValueChange = { titleDraft = it },
                    label = { Text(trEnNow("Gizli Not Başlığı", "Secret Note Title")) },
                    placeholder = { Text(trEnNow("Örn: Toplantı Özeti", "e.g., Meeting Summary")) },
                    visualTransformation = visTransform,
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = bodyDraft,
                    onValueChange = { bodyDraft = it },
                    label = { Text(trEnNow("Gizli Not İçeriği", "Secret Note Content")) },
                    placeholder = { Text(trEnNow("Örn: Proje 42 onaylandı", "e.g., Project 42 approved")) },
                    visualTransformation = visTransform,
                    minLines = 5,
                    maxLines = 8,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

/**
 * Full-screen Safe Practice Dialog allowing the user to rehearse unlocking their active
 * Calculator or Notes camouflage directly from Settings without locking the vault!
 */
@Composable
fun CamouflagePracticeDialog(
    mode: CamouflageMode,
    onDismiss: () -> Unit,
    onSuccess: () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = true,
            dismissOnClickOutside = false,
        ),
    ) {
        when (mode) {
            CamouflageMode.CALCULATOR -> DecoyCalculatorScreen(
                practiceMode = true,
                onCancelPractice = onDismiss,
                onSecretUnlockTriggered = onSuccess,
            )
            CamouflageMode.NOTES -> DecoyNotesScreen(
                practiceMode = true,
                onCancelPractice = onDismiss,
                onSecretUnlockTriggered = onSuccess,
            )
            else -> onDismiss()
        }
    }
}
