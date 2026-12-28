package org.shadow.app.ui.camouflage

import org.shadow.app.ui.trEnNow

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.ui.theme.ShadowColors
import java.util.Locale

/**
 * Fully functional multi-operator Calculator Decoy (`PRT-18` FIXED):
 * - Proper operator precedence (`*`, `/` before `+`, `-`) & negative number support!
 * - Single clean `=` button (no duplicate `=`, adds `+/-` sign flip!).
 * - Reads custom user-configured unlock formula from `AppCamouflageManager.getCalcTrigger`.
 */
@Composable
fun DecoyCalculatorScreen(
    secretFormula: String? = null,
    onSecretUnlockTriggered: () -> Unit,
) {
    val context = LocalContext.current
    val effectiveFormula = remember(secretFormula) {
        secretFormula?.takeIf { it.isNotBlank() } ?: AppCamouflageManager.getCalcTrigger(context)
    }
    var display by remember { mutableStateOf("0") }
    var rawSequence by remember { mutableStateOf("") }

    fun evaluateExpression(expr: String): String {
        val errText = trEnNow("Hata", "Error")
        val clean = expr.trimEnd('=').replace(" ", "")
        if (clean.isEmpty()) return "0"
        return runCatching {
            val nums = ArrayList<Double>()
            val ops = ArrayList<Char>()
            var i = 0
            while (i < clean.length) {
                val ch = clean[i]
                val isUnarySign = (ch == '-' || ch == '+') && (i == 0 || clean[i - 1] in "+-*/(")
                if (ch.isDigit() || ch == '.' || isUnarySign) {
                    val start = i
                    i++
                    while (i < clean.length && (clean[i].isDigit() || clean[i] == '.')) i++
                    var num = clean.substring(start, i).toDoubleOrNull() ?: return errText
                    if (i < clean.length && clean[i] == '%') {
                        num /= 100.0
                        i++
                    }
                    nums.add(num)
                } else if (ch == '(') {
                    ops.add(ch)
                    i++
                } else if (ch == ')') {
                    while (ops.isNotEmpty() && ops.last() != '(') {
                        if (!applyTopOp(nums, ops)) return errText
                    }
                    if (ops.isEmpty()) return errText
                    ops.removeAt(ops.lastIndex)
                    i++
                } else if (ch in "+-*/") {
                    while (ops.isNotEmpty() && ops.last() != '(' && precedence(ops.last()) >= precedence(ch)) {
                        if (!applyTopOp(nums, ops)) return errText
                    }
                    ops.add(ch)
                    i++
                } else {
                    return errText
                }
            }
            while (ops.isNotEmpty()) {
                if (!applyTopOp(nums, ops)) return errText
            }
            val res = nums.singleOrNull() ?: return errText
            if (res.isNaN() || res.isInfinite()) return errText
            if (res % 1.0 == 0.0 && kotlin.math.abs(res) < 1e15) {
                res.toLong().toString()
            } else {
                String.format(Locale.US, "%.6f", res).trimEnd('0').trimEnd('.')
            }
        }.getOrDefault(errText)
    }

    fun press(key: String) {
        when (key) {
            "C" -> {
                display = "0"
                rawSequence = ""
            }
            "⌫" -> {
                rawSequence = rawSequence.dropLast(1)
                display = rawSequence.ifEmpty { "0" }
            }
            "+/-" -> {
                rawSequence = if (rawSequence.startsWith("-")) rawSequence.drop(1)
                else if (rawSequence.isNotEmpty()) "-$rawSequence"
                else "-"
                display = rawSequence.ifEmpty { "0" }
            }
            "()" -> {
                val opens = rawSequence.count { it == '(' }
                val closes = rawSequence.count { it == ')' }
                val next = if (opens > closes && rawSequence.lastOrNull()?.let { it.isDigit() || it == ')' } == true) ")" else "("
                rawSequence += next
                display = rawSequence
            }
            "=" -> {
                val candidate = "$rawSequence="
                if (candidate == effectiveFormula || candidate.endsWith(effectiveFormula)) {
                    rawSequence = ""
                    display = "0"
                    onSecretUnlockTriggered()
                } else {
                    val errText = trEnNow("Hata", "Error")
                    val result = evaluateExpression(candidate)
                    display = result
                    rawSequence = if (result == errText) "" else result
                }
            }
            else -> {
                rawSequence += key
                display = rawSequence
            }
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
                .padding(16.dp),
            verticalArrangement = Arrangement.Bottom
        ) {
            Text(
                text = display,
                color = MaterialTheme.colorScheme.onBackground,
                fontSize = 44.sp,
                fontWeight = FontWeight.Light,
                textAlign = TextAlign.End,
                maxLines = 2,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 20.dp)
            )
            val grid = listOf(
                listOf("C", "()", "%", "/"),
                listOf("7", "8", "9", "*"),
                listOf("4", "5", "6", "-"),
                listOf("1", "2", "3", "+"),
                listOf("+/-", "0", ".", "="),
                listOf("⌫")
            )
            grid.forEach { row ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    row.forEach { key ->
                        val isOp = key in listOf("/", "*", "-", "+", "=", "%", "()")
                        Button(
                            onClick = { press(key) },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (key == "=") {
                                    MaterialTheme.colorScheme.primary
                                } else if (isOp) {
                                    MaterialTheme.colorScheme.secondaryContainer
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant
                                },
                                contentColor = if (key == "=") {
                                    MaterialTheme.colorScheme.onPrimary
                                } else {
                                    MaterialTheme.colorScheme.onSurface
                                },
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .height(58.dp)
                        ) {
                            Text(key, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }
    }
}

private fun precedence(op: Char): Int = when (op) {
    '*', '/' -> 2
    '+', '-' -> 1
    else -> 0
}

private fun applyTopOp(nums: ArrayList<Double>, ops: ArrayList<Char>): Boolean {
    if (nums.size < 2 || ops.isEmpty()) return false
    val b = nums.removeAt(nums.lastIndex)
    val a = nums.removeAt(nums.lastIndex)
    val op = ops.removeAt(ops.lastIndex)
    val r = when (op) {
        '+' -> a + b
        '-' -> a - b
        '*' -> a * b
        '/' -> if (b == 0.0) Double.NaN else a / b
        else -> Double.NaN
    }
    if (r.isNaN() || r.isInfinite()) return false
    nums.add(r)
    return true
}

/**
 * Persistent innocent local Notes Decoy (`PRT-18` FIXED):
 * - Persists user notes in SharedPreferences across restarts (wiped atomically on Panic Wipe).
 * - Reads custom user-configured secret phrase from `AppCamouflageManager.getNotesTrigger`.
 */
@Composable
fun DecoyNotesScreen(
    secretTriggerPhrase: String? = null,
    onSecretUnlockTriggered: () -> Unit,
) {
    val context = LocalContext.current
    val effectiveTrigger = remember(secretTriggerPhrase) {
        secretTriggerPhrase?.takeIf { it.isNotBlank() } ?: AppCamouflageManager.getNotesTrigger(context)
    }
    val notes = remember {
        mutableStateListOf<String>().apply {
            addAll(AppCamouflageManager.loadDecoyNotes(context))
        }
    }
    var draft by remember { mutableStateOf("") }
    var searchQuery by remember { mutableStateOf("") }
    var editingIndex by remember { mutableStateOf<Int?>(null) }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(trEnNow("Notlar", "Notes"), color = MaterialTheme.colorScheme.onBackground, fontSize = 24.sp, fontWeight = FontWeight.Bold)
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                label = { Text(trEnNow("Notlarda ara...", "Search notes...")) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it },
                label = { Text(if (editingIndex != null) trEnNow("Notu düzenle...", "Edit note...") else trEnNow("Yeni not ekle...", "Add new note...")) },
                modifier = Modifier.fillMaxWidth()
            )
            Button(
                onClick = {
                    val trimmed = draft.trim()
                    draft = ""
                    if (trimmed == effectiveTrigger) {
                        editingIndex = null
                        onSecretUnlockTriggered()
                    } else if (trimmed.isNotEmpty()) {
                        val idx = editingIndex
                        if (idx != null && idx in notes.indices) {
                            notes[idx] = trimmed
                            editingIndex = null
                        } else {
                            notes.add(0, trimmed)
                        }
                        AppCamouflageManager.saveDecoyNotes(context, notes.toList())
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (editingIndex != null) trEnNow("Güncelle", "Update") else trEnNow("Kaydet", "Save"))
            }
            Spacer(modifier = Modifier.height(4.dp))
            val visibleIndexed = notes.mapIndexed { i, n -> i to n }
                .filter { (_, n) -> searchQuery.isBlank() || n.contains(searchQuery, ignoreCase = true) }
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                itemsIndexed(visibleIndexed) { _, (origIdx, note) ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 12.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(note, color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                            IconButton(onClick = {
                                editingIndex = origIdx
                                draft = note
                            }) {
                                Icon(Icons.Rounded.Edit, contentDescription = trEnNow("Düzenle", "Edit"), tint = MaterialTheme.colorScheme.primary)
                            }
                            IconButton(onClick = {
                                if (origIdx in notes.indices) {
                                    notes.removeAt(origIdx)
                                    val curEdit = editingIndex
                                    if (curEdit != null) {
                                        when {
                                            curEdit == origIdx -> {
                                                editingIndex = null
                                                draft = ""
                                            }
                                            origIdx < curEdit -> editingIndex = curEdit - 1
                                        }
                                    }
                                    AppCamouflageManager.saveDecoyNotes(context, notes.toList())
                                }
                            }) {
                                Icon(Icons.Rounded.DeleteOutline, contentDescription = trEnNow("Sil", "Delete"), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
}
