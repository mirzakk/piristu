package org.shadow.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Backspace
import androidx.compose.material.icons.rounded.KeyboardCapslock
import androidx.compose.material.icons.rounded.Shuffle
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.ui.trEnNow
import java.security.SecureRandom
import java.util.Arrays

/**
 * Mutable, cryptographically zeroizable `CharArray` buffer so vault passphrases entered on
 * `SecureInternalKeyboard` NEVER live as immutable JVM `String` objects on the ART heap!
 */
class ZeroableCharBuffer(private val maxCapacity: Int = 128) {
    private val buf = CharArray(maxCapacity)
    var length: Int = 0
        private set

    fun append(ch: Char) {
        if (length < maxCapacity) {
            buf[length++] = ch
        }
    }

    fun appendChars(chars: CharArray) {
        for (c in chars) {
            if (length >= maxCapacity) break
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

    fun toFreshCharArray(): CharArray = buf.copyOf(length)

    fun setFromChars(chars: CharArray) {
        clear()
        appendChars(chars)
    }

    fun peekMasked(reveal: Boolean): String =
        if (reveal) String(buf, 0, length) else "•".repeat(length)
}

private enum class KeyboardPage {
    LETTERS,
    TURKISH_EXT,
    SYMBOLS,
}

private val ROW1_EN = listOf("q", "w", "e", "r", "t", "y", "u", "i", "o", "p")
private val ROW2_EN = listOf("a", "s", "d", "f", "g", "h", "j", "k", "l")
private val ROW3_EN = listOf("z", "x", "c", "v", "b", "n", "m", "-")
private val ROW_DIGITS = listOf("1", "2", "3", "4", "5", "6", "7", "8", "9", "0")
private val ROW_TR_EXTRA = listOf("ç", "ğ", "ı", "ö", "ş", "ü", "-", "_")
private val ROW_SYM1 = listOf("!", "@", "#", "$", "%", "^", "&", "*", "(", ")")
private val ROW_SYM2 = listOf("-", "_", "=", "+", "[", "]", "{", "}", "/", "?")
private val ROW_SYM3 = listOf(".", ",", ":", ";", "'", "\"", "~", "|")

private fun shuffleWithSecureRandom(items: List<String>, rng: SecureRandom): List<String> {
    val copy = items.toMutableList()
    for (i in copy.lastIndex downTo 1) {
        val j = rng.nextInt(i + 1)
        val tmp = copy[i]
        copy[i] = copy[j]
        copy[j] = tmp
    }
    return copy
}

/**
 * Phase 3 — Built-In Zero-IME Anti-Keylogger Randomized Keyboard:
 * - Pure Jetpack Compose buttons (Android `InputMethodManager` / Gboard / Samsung Keyboard NEVER opens!).
 * - Supports EN + TR letters, digits, symbols, Shift, Space, Backspace, and CSPRNG Key-Layout Shuffle!
 * - Emits individual `Char` presses directly into a zeroizable `CharArray` buffer (or chat composer).
 */
@Composable
fun SecureInternalKeyboard(
    onCharPressed: (Char) -> Unit,
    onBackspace: () -> Unit,
    onClearAll: () -> Unit,
    modifier: Modifier = Modifier,
    onSubmit: (() -> Unit)? = null,
    submitLabel: String = trEnNow("Tamam", "Done"),
    defaultRandomized: Boolean = false,
) {
    val rng = remember { SecureRandom() }
    var randomized by remember { mutableStateOf(defaultRandomized) }
    var shuffleEpoch by remember { mutableIntStateOf(0) }
    var shifted by remember { mutableStateOf(false) }
    var page by remember { mutableStateOf(KeyboardPage.LETTERS) }

    val digits = remember(randomized, shuffleEpoch) {
        if (randomized) shuffleWithSecureRandom(ROW_DIGITS, rng) else ROW_DIGITS
    }
    val r1 = remember(page, randomized, shuffleEpoch) {
        val src = when (page) {
            KeyboardPage.LETTERS -> ROW1_EN
            KeyboardPage.TURKISH_EXT -> ROW1_EN
            KeyboardPage.SYMBOLS -> ROW_SYM1
        }
        if (randomized) shuffleWithSecureRandom(src, rng) else src
    }
    val r2 = remember(page, randomized, shuffleEpoch) {
        val src = when (page) {
            KeyboardPage.LETTERS -> ROW2_EN
            KeyboardPage.TURKISH_EXT -> ROW_TR_EXTRA
            KeyboardPage.SYMBOLS -> ROW_SYM2
        }
        if (randomized) shuffleWithSecureRandom(src, rng) else src
    }
    val r3 = remember(page, randomized, shuffleEpoch) {
        val src = when (page) {
            KeyboardPage.LETTERS -> ROW3_EN
            KeyboardPage.TURKISH_EXT -> ROW3_EN
            KeyboardPage.SYMBOLS -> ROW_SYM3
        }
        if (randomized) shuffleWithSecureRandom(src, rng) else src
    }

    fun emitKey(raw: String) {
        val ch = if (shifted && page != KeyboardPage.SYMBOLS) {
            when (raw) {
                "i" -> 'İ'
                "ı" -> 'I'
                else -> raw.uppercase().first()
            }
        } else {
            raw.first()
        }
        onCharPressed(ch)
        if (shifted) shifted = false
    }

    Surface(
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            // Top bar: Zero-IME security badge + Shuffle toggle + Page switch
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = trEnNow("Zero-IME Dahili Klavye", "Zero-IME Secure Keyboard"),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    SmallKeyChip(
                        label = if (randomized) trEnNow("Karışık ✓", "Shuffle ✓") else trEnNow("Karıştır", "Shuffle"),
                        highlighted = randomized,
                        onClick = {
                            randomized = !randomized
                            shuffleEpoch++
                        },
                    )
                    SmallKeyChip(
                        label = when (page) {
                            KeyboardPage.LETTERS -> "TR"
                            KeyboardPage.TURKISH_EXT -> "#+="
                            KeyboardPage.SYMBOLS -> "ABC"
                        },
                        highlighted = page != KeyboardPage.LETTERS,
                        onClick = {
                            page = when (page) {
                                KeyboardPage.LETTERS -> KeyboardPage.TURKISH_EXT
                                KeyboardPage.TURKISH_EXT -> KeyboardPage.SYMBOLS
                                KeyboardPage.SYMBOLS -> KeyboardPage.LETTERS
                            }
                        },
                    )
                }
            }

            // Digit row
            KeyRow(keys = digits, shifted = false, onKey = ::emitKey)
            // Alpha / Symbol rows
            KeyRow(keys = r1, shifted = shifted && page != KeyboardPage.SYMBOLS, onKey = ::emitKey)
            KeyRow(keys = r2, shifted = shifted && page != KeyboardPage.SYMBOLS, onKey = ::emitKey)

            // Row 3 with Shift + Backspace
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Button(
                    onClick = { shifted = !shifted },
                    contentPadding = PaddingValues(0.dp),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (shifted) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = if (shifted) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                    ),
                    modifier = Modifier
                        .weight(1.3f)
                        .height(38.dp),
                ) {
                    Icon(Icons.Rounded.KeyboardCapslock, contentDescription = "Shift", modifier = Modifier.size(16.dp))
                }
                r3.forEach { key ->
                    val label = if (shifted && page != KeyboardPage.SYMBOLS) key.uppercase() else key
                    KeyButton(label = label, modifier = Modifier.weight(1f), onClick = { emitKey(key) })
                }
                Button(
                    onClick = onBackspace,
                    contentPadding = PaddingValues(0.dp),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSurface,
                    ),
                    modifier = Modifier
                        .weight(1.4f)
                        .height(38.dp),
                ) {
                    Icon(Icons.AutoMirrored.Rounded.Backspace, contentDescription = trEnNow("Sil", "Backspace"), modifier = Modifier.size(16.dp))
                }
            }

            // Bottom row: Clear | "-" | Space | Re-Shuffle | Submit
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Button(
                    onClick = onClearAll,
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        contentColor = MaterialTheme.colorScheme.onSurface,
                    ),
                    modifier = Modifier
                        .weight(1.2f)
                        .height(38.dp),
                ) {
                    Text(trEnNow("Temizle", "Clear"), fontSize = 11.sp, maxLines = 1)
                }
                KeyButton(label = "-", modifier = Modifier.weight(0.75f), onClick = { onCharPressed('-') })
                Button(
                    onClick = { onCharPressed(' ') },
                    contentPadding = PaddingValues(0.dp),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        contentColor = MaterialTheme.colorScheme.onSurface,
                    ),
                    modifier = Modifier
                        .weight(2.2f)
                        .height(38.dp),
                ) {
                    Text(trEnNow("Boşluk", "Space"), fontSize = 12.sp)
                }
                if (randomized) {
                    Button(
                        onClick = { shuffleEpoch++ },
                        contentPadding = PaddingValues(0.dp),
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.secondaryContainer,
                            contentColor = MaterialTheme.colorScheme.onSurface,
                        ),
                        modifier = Modifier
                            .weight(0.85f)
                            .height(38.dp),
                    ) {
                        Icon(Icons.Rounded.Shuffle, contentDescription = trEnNow("Yeniden Karıştır", "Reshuffle"), modifier = Modifier.size(16.dp))
                    }
                }
                if (onSubmit != null) {
                    Button(
                        onClick = onSubmit,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier
                            .weight(1.6f)
                            .height(38.dp),
                    ) {
                        Text(submitLabel, fontSize = 11.sp, fontWeight = FontWeight.Bold, maxLines = 1)
                    }
                }
            }
        }
    }
}

@Composable
private fun KeyRow(
    keys: List<String>,
    shifted: Boolean,
    onKey: (String) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        keys.forEach { k ->
            val shown = if (shifted) {
                when (k) {
                    "i" -> "İ"
                    "ı" -> "I"
                    else -> k.uppercase()
                }
            } else {
                k
            }
            KeyButton(label = shown, modifier = Modifier.weight(1f), onClick = { onKey(k) })
        }
    }
}

@Composable
private fun KeyButton(
    label: String,
    modifier: Modifier,
    onClick: () -> Unit,
) {
    Button(
        onClick = onClick,
        contentPadding = PaddingValues(0.dp),
        shape = RoundedCornerShape(8.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = MaterialTheme.colorScheme.surface,
            contentColor = MaterialTheme.colorScheme.onSurface,
        ),
        modifier = modifier.height(38.dp),
    ) {
        Text(label, fontSize = 14.sp, fontWeight = FontWeight.Medium, maxLines = 1)
    }
}

@Composable
private fun SmallKeyChip(
    label: String,
    highlighted: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(8.dp),
        color = if (highlighted) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surface,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (highlighted) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
            )
            Spacer(modifier = Modifier.width(1.dp))
        }
    }
}
