package org.shadow.app.ui.airgap

import android.app.Activity
import android.graphics.Bitmap
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.AirplanemodeActive
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.runBestEffort
import org.shadow.app.security.ClipboardGuard
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.components.QrCodeScannerOverlay
import org.shadow.app.ui.trEnNow
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * Phase 6 — Dedicated 2-Device Air-Gapped Optical Courier UI (True Anti-Pegasus Hardware Split):
 *
 * - **Online Blind Courier (Vaultless Mode):** Runs on an untrusted internet-connected phone with
 *   ZERO vault, ZERO private keys, and ZERO plaintext (`holds_private_keys=false, holds_plaintext=false`).
 *   Even full Pegasus EL1 kernel compromise on this phone sees ONLY encrypted 4096-byte Sphinx ciphertext!
 * - **Offline Air-Gapped Vault Mode:** Runs on a permanently airplane-mode phone holding the PQ-E2EE
 *   vault (zero baseband, zero Wi-Fi/BT zero-click attack surface!). Exchanges encrypted bundles strictly
 *   over bidirectional Luby-Transform Fountain-QR frames.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AirGapCourierScreen(
    vaultUnlocked: Boolean,
    initialOnlineCourierMode: Boolean = !vaultUnlocked,
    onBack: () -> Unit,
    onOfflineVaultUpdated: () -> Unit = {},
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var onlineCourierTab by remember { mutableStateOf(initialOnlineCourierMode || !vaultUnlocked) }
    var integrityKeyHex by remember { mutableStateOf("") }
    var courierProfile by remember { mutableStateOf("tor_only") }
    var courierPtMode by remember { mutableStateOf("direct") }
    var showClusterPanel by remember { mutableStateOf(false) }
    var courierClusterJson by remember { mutableStateOf("") }
    var courierAuditText by remember { mutableStateOf<String?>(null) }
    var statusText by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    val clusterManifestPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val loaded = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use { stream ->
                            val out = ByteArrayOutputStream()
                            val buf = ByteArray(8_192)
                            var total = 0
                            while (true) {
                                val n = stream.read(buf)
                                if (n <= 0) break
                                total += n
                                if (total > 1024 * 1024) throw IllegalArgumentException("Manifest exceeds 1 MiB")
                                out.write(buf, 0, n)
                            }
                            String(out.toByteArray(), Charsets.UTF_8)
                        }.orEmpty()
                    }
                }
                loaded.onSuccess { raw ->
                    if (raw.isNotBlank()) {
                        courierClusterJson = raw
                        showClusterPanel = true
                        statusText = trEnNow(
                            "✓ Küme manifesti yüklendi — 5-Hop Kümeye Bağlan'a dokunun.",
                            "✓ Cluster manifest loaded — tap Connect 5-Hop Cluster."
                        )
                    }
                }.onFailure { ex ->
                    statusText = ex.message ?: "Manifest read error"
                }
            }
        }
    }

    // Incremental CameraX Fountain-QR Scanner state
    var showScanner by remember { mutableStateOf(false) }

    BackHandler {
        if (showScanner) {
            showScanner = false
        } else {
            onBack()
        }
    }
    var scanProgressText by remember { mutableStateOf(trEnNow("Fountain-QR akışına kamerayı tutun...", "Point camera at Fountain-QR stream...")) }
    var scanRank by remember { mutableIntStateOf(0) }
    var scanTotal by remember { mutableIntStateOf(0) }
    var scanReady by remember { mutableStateOf(false) }

    // Batch URI paste / export fallback (100% deterministic for offline transfer & automated E2E)
    var batchUrisInput by remember { mutableStateOf("") }

    // Outbound Animated Fountain-QR Carousel state
    var outboundFrames by remember { mutableStateOf<List<String>>(emptyList()) }
    var animIndex by remember { mutableIntStateOf(0) }
    var paused by remember { mutableStateOf(false) }
    var frameDelayMs by remember { mutableLongStateOf(850L) }
    var qrBitmap by remember { mutableStateOf<Bitmap?>(null) }

    fun refreshCourierAudit() {
        scope.launch {
            val r = withContext(ShadowDispatchers.CryptoIo) {
                ShadowCoreBridge.courierAuditZeroKeyCustody()
            }
            val d = r.optJSONObject("data")
            if (d != null) {
                val role = d.optString("role", "UntrustedOnlineCarrier")
                val vInit = d.optBoolean("vault_initialized", false)
                val hasKeys = d.optBoolean("holds_private_keys", false)
                val hasPlain = d.optBoolean("holds_plaintext_messages", false)
                val hasContacts = d.optBoolean("holds_contact_identities", false)
                val relays = d.optLong("total_relays_completed", 0L)
                courierAuditText = trEnNow(
                    "Sıfır-Anahtar Kanıtı: rol=$role · kasa=$vInit · özelAnahtar=$hasKeys · düzMetin=$hasPlain · rehber=$hasContacts · röle=$relays",
                    "Zero-Key Proof: role=$role · vault=$vInit · privateKeys=$hasKeys · plaintext=$hasPlain · contacts=$hasContacts · relays=$relays"
                )
            }
        }
    }

    LaunchedEffect(onlineCourierTab) {
        if (onlineCourierTab) {
            withContext(ShadowDispatchers.CryptoIo) {
                ShadowCoreBridge.courierInit(integrityKeyHex.takeIf { it.trim().length == 64 })
            }
            refreshCourierAudit()
        }
    }

    LaunchedEffect(outboundFrames, paused, frameDelayMs) {
        while (outboundFrames.size > 1 && !paused) {
            delay(frameDelayMs)
            animIndex = (animIndex + 1) % outboundFrames.size
        }
    }

    val activeUri = if (outboundFrames.isNotEmpty()) outboundFrames[animIndex % outboundFrames.size] else null
    LaunchedEffect(activeUri) {
        qrBitmap = if (activeUri.isNullOrBlank()) null else {
            withContext(Dispatchers.Default) {
                SecureMediaAndNfcManager.renderQrBitmap(activeUri, 720)
            }
        }
    }

    DisposableEffect(outboundFrames.isNotEmpty()) {
        val act = context as? Activity
        val prev = act?.window?.attributes?.screenBrightness ?: -1f
        if (outboundFrames.isNotEmpty() && act != null && prev < 0.78f) {
            runBestEffort {
                val lp = act.window.attributes
                lp.screenBrightness = 0.78f
                act.window.attributes = lp
            }
        }
        onDispose {
            if (act != null) {
                runBestEffort {
                    val lp = act.window.attributes
                    lp.screenBrightness = prev
                    act.window.attributes = lp
                }
            }
        }
    }

    if (showScanner) {
        QrCodeScannerOverlay(
            title = if (onlineCourierTab) {
                trEnNow("Çevrimdışı Kasa QR Akışını Tara", "Scan Offline Vault QR Stream")
            } else {
                trEnNow("Online Kurye Yanıt QR Akışını Tara", "Scan Online Courier Reply QR Stream")
            },
            continuousMode = true,
            statusSubtitle = scanProgressText,
            onQrScanned = { raw ->
                val uri = StealthStorageConfig.normalizeQrDropletUri(raw)
                if (!uri.startsWith(StealthStorageConfig.legacyQrPrefix)) return@QrCodeScannerOverlay
                scope.launch {
                    val resp = withContext(ShadowDispatchers.CryptoIo) {
                        if (onlineCourierTab) ShadowCoreBridge.courierIngestOfflineDroplet(uri)
                        else ShadowCoreBridge.offlineIngestCarrierDroplet(uri)
                    }
                    val d = resp.optJSONObject("data")
                    if (resp.optString("status") == "ok" && d != null) {
                        val r = d.optInt("rank", 0)
                        val t = d.optInt("total", 0)
                        val done = d.optBoolean("solved", false)
                        scanRank = r
                        scanTotal = t
                        scanProgressText = trEnNow("Fountain-QR İlerleme: $r / $t", "Fountain-QR Progress: $r / $t")
                        if (done) {
                            showScanner = false
                            scanReady = true
                            if (onlineCourierTab) {
                                statusText = trEnNow(
                                    "✓ Çevrimdışı kasa paketi birleştirildi ($r/$t) — Şimdi 'Kör Röle Çalıştır'a basın!",
                                    "✓ Offline vault bundle decoded ($r/$t) — Tap 'Execute Blind Relay' now!"
                                )
                            } else {
                                val ev = d.optInt("ingested_events", 0)
                                statusText = trEnNow(
                                    "✓ Online kurye yanıtı çevrimdışı kasaya işlendi ($ev yeni olay)!",
                                    "✓ Courier reply ingested into offline vault ($ev new events)!"
                                )
                                onOfflineVaultUpdated()
                            }
                        }
                    } else {
                        scanProgressText = resp.optString("message", "QR frame rejected")
                    }
                }
            },
            onDismiss = { showScanner = false },
        )
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = trEnNow("Geri", "Back"))
                    }
                },
                title = {
                    Text(
                        trEnNow("2-Cihaz Air-Gap Optik Kurye", "2-Device Air-Gap Optical Courier"),
                        fontWeight = FontWeight.Bold,
                    )
                },
            )
        }
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Honest Anti-Pegasus Architectural Banner
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Text(
                            trEnNow("Gerçek Anti-Pegasus Donanım Ayrımı", "True Anti-Pegasus Hardware Air-Gap"),
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleSmall,
                        )
                    }
                    Text(
                        trEnNow(
                            "Çekirdek seviyesi zero-click casus yazılımlar (Pegasus/Graphite) internete bağlı bir telefonu ele geçirse bile, anahtarlar yalnızca kalıcı uçak modundaki Çevrimdışı Kasa cihazında kalır. İnternete bağlı Kör Kurye 0 özel anahtar ve 0 düz metin tutar.",
                            "Even if zero-click kernel spyware (Pegasus/Graphite) compromises an online phone, keys never leave the permanently airplane-mode Offline Vault device. The online Blind Courier holds 0 private keys and 0 plaintext."
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }

            // Role Switcher: Vaultless Online Blind Courier vs Offline Air-Gapped Vault
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = onlineCourierTab,
                    onClick = { onlineCourierTab = true },
                    label = { Text(trEnNow("Online Kör Kurye (0 Anahtar)", "Online Blind Courier (0 Keys)"), fontSize = 11.sp) },
                    modifier = Modifier.weight(1f),
                )
                if (vaultUnlocked) {
                    FilterChip(
                        selected = !onlineCourierTab,
                        onClick = { onlineCourierTab = false },
                        label = { Text(trEnNow("Çevrimdışı Kasa (Uçak Modu)", "Offline Vault (Air-Gap)"), fontSize = 11.sp) },
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            if (onlineCourierTab) {
                // ONLINE BLIND COURIER MODE (VAULTLESS)
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                            Text(trEnNow("Sıfır-Anahtarlı Online Kurye İstasyonu", "Vaultless Blind Online Courier"), fontWeight = FontWeight.Bold)
                        }
                        courierAuditText?.let {
                            Text(it, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.primary)
                        }

                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            listOf(
                                "tor_only" to "Tor 3-Hop",
                                "balanced" to "Tor + BEP-44",
                                "max_paranoia" to "5-Plane Max",
                            ).forEach { (id, lbl) ->
                                FilterChip(
                                    selected = courierProfile == id,
                                    onClick = { courierProfile = id },
                                    label = { Text(lbl, fontSize = 11.sp) },
                                )
                            }
                        }

                        OutlinedTextField(
                            value = integrityKeyHex,
                            onValueChange = { integrityKeyHex = it },
                            label = { Text(trEnNow("Opsiyonel Air-Gap MAC Anahtarı (64-hex)", "Optional Air-Gap MAC Key (64-hex)")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                enabled = !busy,
                                onClick = {
                                    busy = true
                                    ShadowDebugTrace.ui("AirGapCourierScreen", "courier_connect_global")
                                    scope.launch {
                                        val cacheDir = File(StealthStorageConfig.vaultDir(context), "courier_net_cache").absolutePath
                                        val r = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.courierInit(integrityKeyHex.takeIf { it.trim().length == 64 })
                                            ShadowCoreBridge.courierEnableGlobalNet(
                                                profile = courierProfile,
                                                pluggableTransport = courierPtMode,
                                                cacheDir = cacheDir,
                                                localSimulationOnly = false,
                                            )
                                        }
                                        busy = false
                                        refreshCourierAudit()
                                        statusText = if (r.optString("status") == "ok") {
                                            trEnNow("✓ Kör Kurye anonimlik ağına ($courierProfile) bağlandı!", "✓ Blind Courier connected to anonymity net ($courierProfile)!")
                                        } else {
                                            r.optString("message", "Courier net error")
                                        }
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Ağı Başlat", "Start Net"), fontSize = 12.sp) }

                            OutlinedButton(
                                enabled = !busy,
                                onClick = {
                                    busy = true
                                    scope.launch {
                                        val r = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.courierInit(integrityKeyHex.takeIf { it.trim().length == 64 })
                                            ShadowCoreBridge.courierEnableGlobalNet(localSimulationOnly = true)
                                        }
                                        busy = false
                                        refreshCourierAudit()
                                        statusText = if (r.optString("status") == "ok") {
                                            trEnNow("✓ Kör Kurye yerel simülasyon rölesiyle hazır!", "✓ Blind Courier ready on local relay!")
                                        } else r.optString("message")
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Yerel Test Ağı", "Local Relay"), fontSize = 12.sp) }
                        }

                        OutlinedButton(
                            enabled = !busy,
                            onClick = { showClusterPanel = !showClusterPanel },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                if (showClusterPanel) trEnNow("Özel 5-Hop Küme Panelini Gizle", "Hide Self-Hosted 5-Hop Cluster")
                                else trEnNow("Özel 5-Hop Küme Bağla (JSON Manifest)", "Connect Self-Hosted 5-Hop Cluster (JSON)"),
                                fontSize = 12.sp,
                            )
                        }

                        if (showClusterPanel) {
                            OutlinedTextField(
                                value = courierClusterJson,
                                onValueChange = { courierClusterJson = it },
                                label = { Text(trEnNow("5-Hop Küme Manifesti (JSON)", "5-Hop Cluster Manifest (JSON)")) },
                                minLines = 2,
                                maxLines = 4,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    enabled = !busy,
                                    onClick = {
                                        VaultSessionManager.markSystemPickerLaunched()
                                        clusterManifestPicker.launch(arrayOf("application/json", "text/plain", "*/*"))
                                    },
                                    modifier = Modifier.weight(1f),
                                ) { Text(trEnNow(".json Seç", "Pick .json"), fontSize = 12.sp) }
                                Button(
                                    enabled = !busy && courierClusterJson.isNotBlank(),
                                    onClick = {
                                        busy = true
                                        ShadowDebugTrace.ui("AirGapCourierScreen", "courier_connect_live_cluster")
                                        scope.launch {
                                            var parsedBoxesCount = 0
                                            var parsedMixCount = 0
                                            val r = withContext(ShadowDispatchers.CryptoIo) {
                                                runCatching {
                                                    val parsed = ShadowCoreBridge.parseClusterManifestJson(courierClusterJson)
                                                    if (parsed.boxes.isEmpty()) {
                                                        throw IllegalArgumentException(
                                                            trEnNow("Manifestte geçerli posta kutusu (boxes) bulunamadı.", "No valid box endpoints found in manifest.")
                                                        )
                                                    }
                                                    parsedBoxesCount = parsed.boxes.size
                                                    parsedMixCount = parsed.mixnodes.size
                                                    ShadowCoreBridge.courierInit(integrityKeyHex.takeIf { it.trim().length == 64 })
                                                    ShadowCoreBridge.courierConfigureLiveCluster(
                                                        boxReplicas = parsed.boxes,
                                                        mixnodes = parsed.mixnodes,
                                                        delegateAddr = parsed.delegateAddr,
                                                        delegatePubB64 = parsed.delegatePubB64,
                                                        dpiMode = parsed.dpiMode,
                                                    )
                                                }.getOrElse { ex ->
                                                    org.json.JSONObject()
                                                        .put("status", "error")
                                                        .put("message", ex.message ?: "Invalid cluster manifest")
                                                }
                                            }
                                            busy = false
                                            refreshCourierAudit()
                                            val d = r.optJSONObject("data")
                                            statusText = if (r.optString("status") == "ok" && d != null) {
                                                val epCount = d.optJSONArray("endpoints")?.length() ?: parsedBoxesCount
                                                trEnNow(
                                                    "✓ Kör Kurye 5-Hop kümeye bağlandı ($epCount uç · $parsedBoxesCount kutu · $parsedMixCount mixnode)!",
                                                    "✓ Blind Courier connected to 5-Hop cluster ($epCount endpoints · $parsedBoxesCount boxes · $parsedMixCount mixnodes)!"
                                                )
                                            } else {
                                                r.optString("message", "Cluster connect failed")
                                            }
                                        }
                                    },
                                    modifier = Modifier.weight(1.2f),
                                ) { Text(trEnNow("5-Hop Kümeye Bağlan", "Connect 5-Hop Cluster"), fontSize = 12.sp) }
                            }
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                enabled = !busy,
                                onClick = {
                                    scope.launch {
                                        withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.courierResetScan() }
                                        scanRank = 0
                                        scanTotal = 0
                                        scanReady = false
                                        scanProgressText = trEnNow("Çevrimdışı kasanın QR akışını tarayın...", "Scan offline vault QR stream...")
                                        showScanner = true
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(trEnNow("1. QR Tara", "1. Scan QR"), fontSize = 12.sp)
                            }

                            Button(
                                enabled = !busy && scanReady,
                                onClick = {
                                    busy = true
                                    ShadowDebugTrace.ui("AirGapCourierScreen", "courier_execute_blind_relay")
                                    scope.launch {
                                        val r = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.courierExecuteBlindRelay(8)
                                        }
                                        busy = false
                                        val d = r.optJSONObject("data")
                                        if (r.optString("status") == "ok" && d != null) {
                                            val arr = d.optJSONArray("reply_qr_uris")
                                            val uris = if (arr != null) List(arr.length()) { arr.optString(it) } else emptyList()
                                            outboundFrames = uris
                                            animIndex = 0
                                            paused = false
                                            batchUrisInput = uris.joinToString("\n")
                                            refreshCourierAudit()
                                            statusText = trEnNow(
                                                "✓ Kör röle tamamlandı: ${d.optInt("outbound_relayed")} giden, ${d.optInt("inbound_fetched")} gelen şifreli paket · ${uris.size} yanıt QR karesi hazır!",
                                                "✓ Blind relay complete: ${d.optInt("outbound_relayed")} outbound, ${d.optInt("inbound_fetched")} inbound ciphertext · ${uris.size} reply QR frames ready!"
                                            )
                                        } else {
                                            statusText = r.optString("message", "Blind relay failed")
                                        }
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(trEnNow("2. Kör Röle", "2. Relay"), fontSize = 12.sp)
                            }
                        }

                        // Deterministic Batch Relay fallback (works with pasted QR URIs too!)
                        OutlinedTextField(
                            value = batchUrisInput,
                            onValueChange = { batchUrisInput = it },
                            label = { Text(trEnNow("Fountain-QR Damlacıkları (Yapıştır / Kopyala)", "Fountain-QR Droplets (Paste / Copy)")) },
                            minLines = 2,
                            maxLines = 4,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                enabled = !busy && batchUrisInput.isNotBlank(),
                                onClick = {
                                    busy = true
                                    scope.launch {
                                        val inUris = batchUrisInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                        val r = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.courierRelayBatch(inUris, 8)
                                        }
                                        busy = false
                                        val d = r.optJSONObject("data")
                                        if (r.optString("status") == "ok" && d != null) {
                                            val arr = d.optJSONArray("reply_qr_uris")
                                            val uris = if (arr != null) List(arr.length()) { arr.optString(it) } else emptyList()
                                            outboundFrames = uris
                                            animIndex = 0
                                            paused = false
                                            batchUrisInput = uris.joinToString("\n")
                                            refreshCourierAudit()
                                            statusText = trEnNow(
                                                "✓ Toplu kör röle başarılı: ${uris.size} yanıt QR damlacığı üretildi!",
                                                "✓ Batch blind relay succeeded: ${uris.size} reply QR droplets generated!"
                                            )
                                        } else {
                                            statusText = r.optString("message", "Batch relay failed")
                                        }
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Toplu Kör Röle", "Batch Blind Relay"), fontSize = 12.sp) }
                            OutlinedButton(
                                enabled = batchUrisInput.isNotBlank(),
                                onClick = {
                                    ClipboardGuard.copySensitive(context, "airgap_qr_uris", batchUrisInput)
                                    statusText = trEnNow("✓ QR damlacıkları panoya kopyalandı (30 sn).", "✓ QR droplets copied (30s auto-clear).")
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Damlacıkları Kopyala", "Copy Droplets"), fontSize = 12.sp) }
                        }
                    }
                }
            } else {
                // OFFLINE AIR-GAPPED VAULT MODE (AIRPLANE MODE)
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Rounded.AirplanemodeActive, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                            Text(trEnNow("Çevrimdışı Air-Gap Kasa İstasyonu", "Offline Air-Gap Vault Station"), fontWeight = FontWeight.Bold)
                        }
                        Text(
                            trEnNow(
                                "Bu telefonu kalıcı Uçak Modunda tutun (Wi-Fi/SIM/BT kapalı). Giden şifreli mesajları QR akışıyla Online Kurye'ye yayınlayın, dönen yanıt QR akışını kamerayla içeri alın.",
                                "Keep this phone in permanent Airplane Mode (Wi-Fi/SIM/BT off). Emit encrypted outbox QR frames to your Online Courier and scan the return QR stream back in."
                            ),
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                enabled = !busy,
                                onClick = {
                                    busy = true
                                    scope.launch {
                                        val uris = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.setAirGapRole("offline_vault")
                                            ShadowCoreBridge.exportOfflineAirGapBundleKeepOutbox()
                                        }
                                        busy = false
                                        outboundFrames = uris
                                        animIndex = 0
                                        paused = false
                                        batchUrisInput = uris.joinToString("\n")
                                        statusText = if (uris.isNotEmpty()) {
                                            trEnNow("✓ ${uris.size} karelik şifreli Çevrimdışı Kasa QR akışı hazır!", "✓ ${uris.size}-frame encrypted Offline Vault QR stream ready!")
                                        } else {
                                            trEnNow("Giden kutusu boş — önce bir sohbette çevrimdışı mesaj yazın.", "Outbox empty — compose an offline message in a chat first.")
                                        }
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(trEnNow("1. Giden QR Yay", "1. Emit QR"), fontSize = 12.sp)
                            }
                            Button(
                                enabled = !busy,
                                onClick = {
                                    scope.launch {
                                        withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.offlineResetCarrierScan() }
                                        scanRank = 0
                                        scanTotal = 0
                                        scanProgressText = trEnNow("Online Kurye'nin yanıt QR akışını tarayın...", "Scan Online Courier reply QR stream...")
                                        showScanner = true
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(trEnNow("2. Yanıt QR Tara", "2. Scan Reply"), fontSize = 12.sp)
                            }
                        }

                        OutlinedTextField(
                            value = batchUrisInput,
                            onValueChange = { batchUrisInput = it },
                            label = { Text(trEnNow("Kurye Yanıt QR Damlacıkları (Yapıştır)", "Courier Reply QR Droplets (Paste)")) },
                            minLines = 2,
                            maxLines = 4,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                enabled = !busy && batchUrisInput.isNotBlank(),
                                onClick = {
                                    busy = true
                                    scope.launch {
                                        val inUris = batchUrisInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                        val r = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.ingestCarrierAirGapBundle(inUris)
                                        }
                                        busy = false
                                        if (r.optString("status") == "ok") {
                                            val ev = r.optJSONObject("data")?.optInt("ingested_events", 0) ?: 0
                                            statusText = trEnNow("✓ $ev şifreli olay çevrimdışı kasaya çözüldü!", "✓ Decrypted $ev inbound events into offline vault!")
                                            onOfflineVaultUpdated()
                                        } else {
                                            statusText = r.optString("message", "Ingest failed")
                                        }
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Toplu İçeri Al", "Ingest Batch"), fontSize = 12.sp) }
                            OutlinedButton(
                                enabled = !busy,
                                onClick = {
                                    scope.launch {
                                        val r = withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.confirmAirGapOutboxCleared()
                                        }
                                        statusText = if (r.optString("status") == "ok") {
                                            trEnNow("✓ Giden kutusu onaylandı ve temizlendi.", "✓ Outbox confirmed and cleared.")
                                        } else r.optString("message")
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Gideni Onayla", "Confirm Sent"), fontSize = 12.sp) }
                        }
                    }
                }
            }

            if (busy) {
                CircularProgressIndicator(modifier = Modifier.align(Alignment.CenterHorizontally))
            }

            statusText?.let {
                Text(
                    text = it,
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            // Animated Optical Fountain-QR Carousel
            if (outboundFrames.isNotEmpty() && activeUri != null) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Surface(
                        shape = RoundedCornerShape(20.dp),
                        color = Color.White,
                        shadowElevation = 4.dp,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(252.dp)
                                .padding(10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            val bmp = qrBitmap
                            if (bmp != null && !bmp.isRecycled) {
                                Image(
                                    bitmap = bmp.asImageBitmap(),
                                    contentDescription = trEnNow("Fountain-QR Karesi", "Fountain-QR Frame"),
                                    contentScale = ContentScale.Fit,
                                    filterQuality = FilterQuality.None,
                                    modifier = Modifier.size(232.dp),
                                )
                            } else {
                                CircularProgressIndicator(modifier = Modifier.size(32.dp))
                            }
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(
                            selected = false,
                            onClick = {
                                paused = true
                                animIndex = (animIndex - 1 + outboundFrames.size) % outboundFrames.size
                            },
                            label = { Text("◀", fontSize = 11.sp) },
                        )
                        FilterChip(
                            selected = paused,
                            onClick = { paused = !paused },
                            label = { Text(if (paused) trEnNow("▶ Oynat", "▶ Play") else trEnNow("⏸ Duraklat", "⏸ Pause"), fontSize = 11.sp) },
                        )
                        FilterChip(
                            selected = false,
                            onClick = {
                                paused = true
                                animIndex = (animIndex + 1) % outboundFrames.size
                            },
                            label = { Text("▶", fontSize = 11.sp) },
                        )
                    }
                    Text(
                        text = trEnNow(
                            "Kare ${animIndex + 1} / ${outboundFrames.size} · ${StealthStorageConfig.brandName()} Optical FEC",
                            "Frame ${animIndex + 1} / ${outboundFrames.size} · ${StealthStorageConfig.brandName()} Optical FEC"
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
