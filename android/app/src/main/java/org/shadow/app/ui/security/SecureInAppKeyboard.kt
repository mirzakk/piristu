package org.shadow.app.ui.security

import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.ui.components.springPressScale
import org.shadow.app.ui.trEn
import java.security.SecureRandom

/**
 * Zero-Telemetry In-App Secure Keyboard & Reshuffling PIN Keypad.
 * Pass `reshuffleKey` to force a fresh Fisher-Yates CSPRNG digit permutation on every attempt/step!
 */
@Composable
fun RandomizedSecurePinPad(
    reshuffleKey: Int = 0,
    onDigit: (Char) -> Unit,
    onBackspace: () -> Unit,
    onClear: () -> Unit,
) {
    val digits = remember(reshuffleKey) {
        val list = ('0'..'9').toMutableList()
        val rng = SecureRandom()
        for (i in list.lastIndex downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = list[i]
            list[i] = list[j]
            list[j] = tmp
        }
        list.toList()
    }

    Surface(
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            for (row in 0..2) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    for (col in 0..2) {
                        val ch = digits[row * 3 + col]
                        val src = remember(ch, reshuffleKey) { MutableInteractionSource() }
                        Button(
                            onClick = { onDigit(ch) },
                            interactionSource = src,
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.surface,
                                contentColor = MaterialTheme.colorScheme.onSurface,
                            ),
                            contentPadding = PaddingValues(0.dp),
                            modifier = Modifier
                                .weight(1f)
                                .height(50.dp)
                                .springPressScale(src, 0.92f),
                        ) {
                            Text(ch.toString(), fontWeight = FontWeight.SemiBold, fontSize = 20.sp)
                        }
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = onClear,
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    ),
                    contentPadding = PaddingValues(0.dp),
                    modifier = Modifier
                        .weight(1f)
                        .height(50.dp),
                ) {
                    Text(trEn("Temizle", "Clear"), fontSize = 13.sp, fontWeight = FontWeight.Medium)
                }
                Button(
                    onClick = { onDigit(digits[9]) },
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        contentColor = MaterialTheme.colorScheme.onSurface,
                    ),
                    contentPadding = PaddingValues(0.dp),
                    modifier = Modifier
                        .weight(1f)
                        .height(50.dp),
                ) {
                    Text(digits[9].toString(), fontWeight = FontWeight.SemiBold, fontSize = 20.sp)
                }
                Button(
                    onClick = onBackspace,
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    ),
                    contentPadding = PaddingValues(0.dp),
                    modifier = Modifier
                        .weight(1f)
                        .height(50.dp),
                ) {
                    Text("⌫", fontSize = 18.sp)
                }
            }
        }
    }
}

@Composable
fun SecureInAppQwertyKeyboard(
    onChar: (Char) -> Unit,
    onBackspace: () -> Unit,
    onSend: () -> Unit,
    actionLabel: String? = null,
) {
    val activeLang = org.shadow.app.ui.LocalShadowLang.current
    var upper by remember { mutableStateOf(false) }
    var symbolLayer by remember { mutableStateOf(false) }
    var turkishLayout by remember(activeLang) { mutableStateOf(activeLang == "tr") }

    val rows = remember(upper, symbolLayer, turkishLayout) {
        if (symbolLayer) {
            listOf(
                "1234567890",
                "@#\$%&-+()/",
                "*\"':;!?_~=",
                "[]{}<>\\|^."
            )
        } else {
            val base = if (turkishLayout) {
                listOf(
                    "1234567890",
                    "qwertyuıopğü",
                    "asdfghjklşi",
                    "zxcvbnmöç.,?"
                )
            } else {
                listOf(
                    "1234567890",
                    "qwertyuiop",
                    "asdfghjkl",
                    "zxcvbnm.,?!"
                )
            }
            val locale = if (turkishLayout) java.util.Locale.forLanguageTag("tr") else java.util.Locale.US
            if (upper) base.map { it.uppercase(locale) } else base
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(6.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = trEn("🛡️ Sıfır-Log Dahili Klavye Aktif", "🛡️ Zero-Log Private Keyboard Active"),
                color = MaterialTheme.colorScheme.primary,
                fontSize = 11.sp,
                fontWeight = FontWeight.Medium,
            )
            Text(
                text = if (symbolLayer) "#+=" else if (turkishLayout) "TR" else "EN",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
            )
        }
        rows.forEach { rowStr ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                rowStr.forEach { ch ->
                    val src = remember(ch, symbolLayer, turkishLayout) { MutableInteractionSource() }
                    Button(
                        onClick = { onChar(ch) },
                        interactionSource = src,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.surface,
                            contentColor = MaterialTheme.colorScheme.onSurface,
                        ),
                        contentPadding = PaddingValues(0.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(42.dp)
                            .springPressScale(src, 0.90f),
                    ) {
                        Text(ch.toString(), fontSize = 13.sp)
                    }
                }
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Button(
                onClick = { symbolLayer = !symbolLayer },
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                ),
                contentPadding = PaddingValues(0.dp),
                modifier = Modifier
                    .weight(1.2f)
                    .height(42.dp),
            ) { Text(if (symbolLayer) "ABC" else "#+=", fontSize = 11.sp, fontWeight = FontWeight.Bold) }
            Button(
                onClick = {
                    if (symbolLayer) {
                        turkishLayout = !turkishLayout
                    } else {
                        upper = !upper
                    }
                },
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                ),
                contentPadding = PaddingValues(0.dp),
                modifier = Modifier
                    .weight(1.0f)
                    .height(42.dp),
            ) { Text(if (symbolLayer) (if (turkishLayout) "EN" else "TR") else (if (upper) "⬆" else "⇧"), fontSize = 13.sp) }
            Button(
                onClick = { turkishLayout = !turkishLayout },
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                ),
                contentPadding = PaddingValues(0.dp),
                modifier = Modifier
                    .weight(0.9f)
                    .height(42.dp),
            ) { Text(if (turkishLayout) "TR" else "EN", fontSize = 11.sp) }
            Button(
                onClick = { onChar(' ') },
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                ),
                contentPadding = PaddingValues(0.dp),
                modifier = Modifier
                    .weight(2.6f)
                    .height(42.dp),
            ) { Text(trEn("Boşluk", "Space"), fontSize = 12.sp) }
            Button(
                onClick = onBackspace,
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                ),
                contentPadding = PaddingValues(0.dp),
                modifier = Modifier
                    .weight(1.1f)
                    .height(42.dp),
            ) { Text("⌫", fontSize = 14.sp) }
            Button(
                onClick = onSend,
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                ),
                contentPadding = PaddingValues(0.dp),
                modifier = Modifier
                    .weight(1.5f)
                    .height(42.dp),
            ) { Text(actionLabel ?: trEn("Gönder", "Send"), fontSize = 12.sp, fontWeight = FontWeight.Bold) }
        }
    }
}
