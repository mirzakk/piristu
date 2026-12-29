package org.shadow.app.ui.camouflage

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.DecoyNote
import org.shadow.app.security.NotesCamouflageKey
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.ui.trEnNow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

internal val CalculatorKeypadGrid: List<List<String>> = listOf(
    listOf("C", "()", "%", "/"),
    listOf("7", "8", "9", "*"),
    listOf("4", "5", "6", "-"),
    listOf("1", "2", "3", "+"),
    listOf("+/-", "0", ".", "="),
    listOf("⌫"),
)

internal data class CalculatorReplayState(
    val display: String = "0",
    val lastExpression: String = "",
    val rawSequence: String = "",
    val justEvaluated: Boolean = false,
)

/**
 * Pure deterministic calculator state replay from an ordered token list (`["2","5","+","1","5","=","*","2","="]`).
 * Shared by BOTH `CalculatorKeyRecorderView` (so Undo across `=` or `+/-` never corrupts `rawSequence`)
 * and `DecoyCalculatorScreen` (so backspace cleanly pops atomic tokens like `+/-`).
 */
internal fun replayCalculatorTokens(
    tokens: List<String>,
    errorText: String = "Error",
): CalculatorReplayState {
    var display = "0"
    var lastExpression = ""
    var rawSequence = ""
    var justEvaluated = false

    for (tok in tokens) {
        when (tok) {
            "+/-" -> {
                rawSequence = when {
                    rawSequence.startsWith("-") -> rawSequence.drop(1)
                    rawSequence.isNotEmpty() -> "-$rawSequence"
                    else -> "-"
                }
                display = rawSequence.ifEmpty { "0" }
                justEvaluated = false
            }
            "(" -> {
                rawSequence = if (justEvaluated) "(" else "$rawSequence("
                display = rawSequence
                justEvaluated = false
            }
            ")" -> {
                rawSequence += ")"
                display = rawSequence
                justEvaluated = false
            }
            "=" -> {
                val candidate = "$rawSequence="
                val result = evaluateCalculatorExpression(candidate, errorText)
                lastExpression = if (rawSequence.isNotBlank()) "$rawSequence =" else ""
                display = result
                rawSequence = if (result == errorText) "" else result
                justEvaluated = true
            }
            else -> {
                val isDigitOrDot = tok.length == 1 && (tok[0].isDigit() || tok[0] == '.')
                rawSequence = if (justEvaluated && isDigitOrDot) tok else "$rawSequence$tok"
                display = rawSequence
                justEvaluated = false
            }
        }
    }

    return CalculatorReplayState(
        display = display,
        lastExpression = lastExpression,
        rawSequence = rawSequence,
        justEvaluated = justEvaluated,
    )
}

internal fun resolveParenthesisToken(rawSequence: String): String {
    val opens = rawSequence.count { it == '(' }
    val closes = rawSequence.count { it == ')' }
    return if (opens > closes && rawSequence.lastOrNull()?.let { it.isDigit() || it == ')' } == true) ")" else "("
}

internal fun evaluateCalculatorExpression(
    expr: String,
    errText: String = trEnNow("Hata", "Error"),
): String {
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
 * Shared realistic Calculator keypad grid used by BOTH the real `DecoyCalculatorScreen`
 * and the 3-step interactive `CamouflageSetupWizard` recorder so muscle memory matches 1:1.
 */
@Composable
internal fun CalculatorKeypad(
    onKeyPress: (String) -> Unit,
    buttonHeightDp: Int = 58,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        CalculatorKeypadGrid.forEach { row ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                row.forEach { key ->
                    val isOp = key in listOf("/", "*", "-", "+", "=", "%", "()")
                    Button(
                        onClick = { onKeyPress(key) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = when {
                                key == "=" -> MaterialTheme.colorScheme.primary
                                isOp -> MaterialTheme.colorScheme.secondaryContainer
                                else -> MaterialTheme.colorScheme.surfaceVariant
                            },
                            contentColor = when {
                                key == "=" -> MaterialTheme.colorScheme.onPrimary
                                else -> MaterialTheme.colorScheme.onSurface
                            },
                        ),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(buttonHeightDp.dp),
                    ) {
                        Text(key, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

/**
 * Fully functional multi-operator Calculator Decoy (`PRT-18`):
 * - Proper operator precedence (`*`, `/` before `+`, `-`), parentheses, `%`, and unary sign flip.
 * - Supports BOTH single-step (`48*12=`) AND multi-step chained (`10+5=*2=`) exact secret sequences
 *   verified in constant time against HardwareKeystore-sealed config (zero plaintext leak).
 * - Optional `practiceMode` banner ONLY when explicitly launched from Settings -> "Test Et".
 */
@Composable
fun DecoyCalculatorScreen(
    secretFormula: String? = null,
    practiceMode: Boolean = false,
    onCancelPractice: (() -> Unit)? = null,
    onSecretUnlockTriggered: () -> Unit,
) {
    val context = LocalContext.current
    val errText = trEnNow("Hata", "Error")
    var sessionTokens by remember { mutableStateOf<List<String>>(emptyList()) }
    var state by remember { mutableStateOf(CalculatorReplayState()) }

    fun appendToken(tok: String): List<String> {
        val next = sessionTokens + tok
        return if (next.size > 128) next.takeLast(128) else next
    }

    fun press(key: String) {
        when (key) {
            "C" -> {
                sessionTokens = emptyList()
                state = CalculatorReplayState()
            }
            "⌫" -> {
                if (sessionTokens.isNotEmpty() && sessionTokens.last() != "=") {
                    val nextTokens = sessionTokens.dropLast(1)
                    sessionTokens = nextTokens
                    state = replayCalculatorTokens(nextTokens, errText)
                } else if (state.rawSequence.isNotEmpty()) {
                    val nextRaw = state.rawSequence.dropLast(1)
                    state = state.copy(
                        rawSequence = nextRaw,
                        display = nextRaw.ifEmpty { "0" },
                        justEvaluated = false,
                    )
                }
            }
            "()" -> {
                val tok = resolveParenthesisToken(state.rawSequence)
                val nextTokens = appendToken(tok)
                sessionTokens = nextTokens
                state = replayCalculatorTokens(nextTokens, errText)
            }
            "=" -> {
                val candidate = "${state.rawSequence}="
                val nextTokens = appendToken("=")
                sessionTokens = nextTokens
                val nextHistory = nextTokens.joinToString("")
                if (AppCamouflageManager.matchesCalcTrigger(context, candidate, nextHistory, secretFormula)) {
                    ShadowDebugTrace.ui("DecoyCalculatorScreen", "secret_unlock_matched", "practice=$practiceMode")
                    sessionTokens = emptyList()
                    state = CalculatorReplayState()
                    onSecretUnlockTriggered()
                } else {
                    state = replayCalculatorTokens(nextTokens, errText)
                }
            }
            else -> {
                val nextTokens = appendToken(key)
                sessionTokens = nextTokens
                state = replayCalculatorTokens(nextTokens, errText)
            }
        }
    }

    val display = state.display
    val lastExpression = state.lastExpression

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            if (practiceMode) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = trEnNow(
                                "Canlı Test Modu — Gizli işleminizi yapın",
                                "Live Practice Mode — Enter your secret operation",
                            ),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            modifier = Modifier.weight(1f),
                        )
                        if (onCancelPractice != null) {
                            TextButton(onClick = onCancelPractice) {
                                Text(trEnNow("Kapat", "Close"))
                            }
                        }
                    }
                }
            } else {
                Spacer(modifier = Modifier.height(8.dp))
            }

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.Bottom,
            ) {
                if (lastExpression.isNotBlank()) {
                    Text(
                        text = lastExpression,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 18.sp,
                        textAlign = TextAlign.End,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 4.dp),
                    )
                }
                Text(
                    text = display,
                    color = MaterialTheme.colorScheme.onBackground,
                    fontSize = 44.sp,
                    fontWeight = FontWeight.Light,
                    textAlign = TextAlign.End,
                    maxLines = 2,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 18.dp),
                )
                CalculatorKeypad(onKeyPress = ::press)
            }
        }
    }
}

/**
 * Realistic persistent local Notes Decoy (`PRT-18`):
 * - Dedicated **Başlık (Title)** AND **Not İçeriği (Content)** fields with full persistent CRUD,
 *   search across title & body, and formatted timestamps (indistinguishable from a genuine Notes app).
 * - Unlocks ONLY when a saved note matches BOTH the enrolled secret Title AND secret Body identically
 *   (constant-time check; secret note is NEVER written to the decoy notes list — zero forensic trace!).
 * - Optional `practiceMode` banner ONLY when explicitly launched from Settings -> "Test Et".
 */
@Composable
fun DecoyNotesScreen(
    secretKey: NotesCamouflageKey? = null,
    secretTriggerPhrase: String? = null,
    practiceMode: Boolean = false,
    onCancelPractice: (() -> Unit)? = null,
    onSecretUnlockTriggered: () -> Unit,
) {
    val context = LocalContext.current
    val notes = remember {
        mutableStateListOf<DecoyNote>().apply {
            addAll(AppCamouflageManager.loadDecoyNotes(context))
        }
    }
    var titleDraft by remember { mutableStateOf("") }
    var bodyDraft by remember { mutableStateOf("") }
    var searchQuery by remember { mutableStateOf("") }
    var editingId by remember { mutableStateOf<String?>(null) }
    var editorExpanded by remember { mutableStateOf(true) }
    val dateFmt = remember { SimpleDateFormat("dd MMM HH:mm", Locale.getDefault()) }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (practiceMode) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = trEnNow(
                                "Canlı Test Modu — Gizli başlık ve içeriği kaydedin",
                                "Live Practice Mode — Save your secret title & content",
                            ),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            modifier = Modifier.weight(1f),
                        )
                        if (onCancelPractice != null) {
                            TextButton(onClick = onCancelPractice) {
                                Text(trEnNow("Kapat", "Close"))
                            }
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = trEnNow("Notlar", "Notes"),
                    color = MaterialTheme.colorScheme.onBackground,
                    fontSize = 24.sp,
                    fontWeight = FontWeight.Bold,
                )
                OutlinedButton(
                    onClick = {
                        editingId = null
                        titleDraft = ""
                        bodyDraft = ""
                        editorExpanded = true
                    },
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Text(trEnNow("Yeni Not", "New Note"), fontSize = 12.sp)
                }
            }

            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                trailingIcon = if (searchQuery.isNotEmpty()) {
                    {
                        IconButton(onClick = { searchQuery = "" }) {
                            Icon(Icons.Rounded.Close, contentDescription = trEnNow("Temizle", "Clear"))
                        }
                    }
                } else null,
                label = { Text(trEnNow("Notlarda ara...", "Search notes...")) },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            )

            if (editorExpanded) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = titleDraft,
                            onValueChange = { titleDraft = it },
                            label = { Text(trEnNow("Not Başlığı", "Note Title")) },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = bodyDraft,
                            onValueChange = { bodyDraft = it },
                            label = {
                                Text(
                                    if (editingId != null) trEnNow("Not içeriğini düzenle...", "Edit note content...")
                                    else trEnNow("Not içeriği...", "Note content...")
                                )
                            },
                            minLines = 3,
                            maxLines = 5,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (editingId != null || titleDraft.isNotEmpty() || bodyDraft.isNotEmpty()) {
                                OutlinedButton(
                                    onClick = {
                                        editingId = null
                                        titleDraft = ""
                                        bodyDraft = ""
                                    },
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text(trEnNow("Temizle", "Clear"))
                                }
                            }
                            Button(
                                onClick = {
                                    val tTrim = titleDraft.trim()
                                    val bTrim = bodyDraft.trim()
                                    if (AppCamouflageManager.matchesNotesTrigger(
                                            context = context,
                                            candidateTitle = tTrim,
                                            candidateBody = bTrim,
                                            overrideKey = secretKey,
                                            overrideRawTrigger = secretTriggerPhrase,
                                        )
                                    ) {
                                        // ZERO FORENSIC TRACE: Never save the secret trigger into decoy notes!
                                        ShadowDebugTrace.ui("DecoyNotesScreen", "secret_unlock_matched", "practice=$practiceMode")
                                        titleDraft = ""
                                        bodyDraft = ""
                                        editingId = null
                                        onSecretUnlockTriggered()
                                        return@Button
                                    }
                                    if (tTrim.isNotEmpty() || bTrim.isNotEmpty()) {
                                        val effectiveTitle = tTrim.ifEmpty { trEnNow("Başlıksız Not", "Untitled Note") }
                                        val targetId = editingId
                                        if (targetId != null) {
                                            val idx = notes.indexOfFirst { it.id == targetId }
                                            if (idx >= 0) {
                                                notes[idx] = notes[idx].copy(
                                                    title = effectiveTitle,
                                                    body = bTrim,
                                                    updatedAtMillis = System.currentTimeMillis(),
                                                )
                                            }
                                            editingId = null
                                        } else {
                                            notes.add(
                                                0,
                                                DecoyNote(
                                                    id = UUID.randomUUID().toString(),
                                                    title = effectiveTitle,
                                                    body = bTrim,
                                                    updatedAtMillis = System.currentTimeMillis(),
                                                )
                                            )
                                        }
                                        titleDraft = ""
                                        bodyDraft = ""
                                        AppCamouflageManager.saveDecoyNotes(context, notes.toList())
                                    }
                                },
                                modifier = Modifier.weight(2f),
                            ) {
                                Text(if (editingId != null) trEnNow("Güncelle", "Update") else trEnNow("Kaydet", "Save"))
                            }
                        }
                    }
                }
            }

            val visibleNotes = notes.filter { n ->
                searchQuery.isBlank() ||
                    n.title.contains(searchQuery, ignoreCase = true) ||
                    n.body.contains(searchQuery, ignoreCase = true)
            }
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(visibleNotes, key = { it.id }) { note ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp, end = 6.dp, top = 10.dp, bottom = 10.dp),
                            verticalAlignment = Alignment.Top,
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(3.dp),
                            ) {
                                Text(
                                    text = note.title,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 15.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                if (note.body.isNotBlank()) {
                                    Text(
                                        text = note.body,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        fontSize = 13.sp,
                                        maxLines = 3,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Text(
                                    text = dateFmt.format(Date(note.updatedAtMillis)),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                                    fontSize = 11.sp,
                                )
                            }
                            IconButton(onClick = {
                                editingId = note.id
                                titleDraft = note.title
                                bodyDraft = note.body
                                editorExpanded = true
                            }) {
                                Icon(
                                    Icons.Rounded.Edit,
                                    contentDescription = trEnNow("Düzenle", "Edit"),
                                    tint = MaterialTheme.colorScheme.primary,
                                )
                            }
                            IconButton(onClick = {
                                notes.removeAll { it.id == note.id }
                                if (editingId == note.id) {
                                    editingId = null
                                    titleDraft = ""
                                    bodyDraft = ""
                                }
                                AppCamouflageManager.saveDecoyNotes(context, notes.toList())
                            }) {
                                Icon(
                                    Icons.Rounded.DeleteOutline,
                                    contentDescription = trEnNow("Sil", "Delete"),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
