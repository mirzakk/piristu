package org.shadow.app.ui.omega

import org.shadow.app.ui.trEnNow

import android.app.Activity
import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiOmegaDefenseStatus
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.ClipboardGuard
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.ui.components.QrCodeScannerOverlay
import org.shadow.app.runBestEffort

@Composable
fun OmegaDefenseScreen(
    status: UiOmegaDefenseStatus,
    isGlobalZeroServer: Boolean = false,
    initialGlobalNetProfile: String = "tor_only",
    initialGlobalPtMode: String = "direct",
    onSelectIsolationRole: (String) -> Unit,
    onToggleTimezoneFlattening: (Boolean) -> Unit = {},
    onToggleFivePlaneAont: (Boolean) -> Unit = {},
    onRefreshStatus: () -> Unit = {},
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var canaryProbeSeq by remember { mutableIntStateOf(1) }
    var fountainFrames by remember { mutableStateOf<List<String>>(emptyList()) }
    var animIndex by remember { mutableIntStateOf(0) }
    var fountainPaused by remember { mutableStateOf(false) }
    var fountainDelayMs by remember { mutableLongStateOf(900L) }
    var fountainQrBitmap by remember { mutableStateOf<Bitmap?>(null) }
    var tzFlatteningEnabled by remember(status.timezoneFlatteningEnabled) { mutableStateOf(status.timezoneFlatteningEnabled) }
    var fivePlaneEnabled by remember(status.fivePlaneAontEnabled) { mutableStateOf(status.fivePlaneAontEnabled) }
    var showAirGapScanner by remember { mutableStateOf(false) }
    var scanProgressText by remember { mutableStateOf(trEnNow("Air-Gap QR akışına kamerayı tutun...", "Point camera at the Air-Gap QR stream...")) }
    var liveActionResult by remember { mutableStateOf<String?>(null) }

    // Serverless Global Multi-Network Hub state
    var globalNetProfile by remember(initialGlobalNetProfile) { mutableStateOf(initialGlobalNetProfile.ifBlank { "tor_only" }) }
    var globalPtMode by remember(initialGlobalPtMode) { mutableStateOf(initialGlobalPtMode.ifBlank { "direct" }) }
    var bridgeLineInput by remember { mutableStateOf("") }
    var globalNetStatusText by remember { mutableStateOf<String?>(null) }
    // Dual-Device Air-Gap Pairwise MAC Key & Remote Kill-Pill Guardian Manager
    var airGapMacKeyHex by remember { mutableStateOf("") }
    var killPillStatusText by remember { mutableStateOf<String?>(null) }
    var killPillFullDigest by remember { mutableStateOf<String?>(null) }
    var killPillFullVkB64 by remember { mutableStateOf<String?>(null) }
    var killPillGuardianInput by remember { mutableStateOf("") }
    var killPillThresholdInput by remember { mutableStateOf("2") }

    // Smooth camera-friendly Air-Gap QR fountain cadence (default 900ms, pauseable + manual step!)
    LaunchedEffect(fountainFrames, fountainPaused, fountainDelayMs) {
        while (fountainFrames.size > 1 && !fountainPaused) {
            delay(fountainDelayMs)
            animIndex = (animIndex + 1) % fountainFrames.size
        }
    }

    // Async off-main-thread QR rendering (ZERO main-thread stall, ZERO RenderThread recycle crash!)
    val activeFountainUri = if (fountainFrames.isNotEmpty()) fountainFrames[animIndex % fountainFrames.size] else null
    LaunchedEffect(activeFountainUri) {
        if (activeFountainUri.isNullOrBlank()) {
            fountainQrBitmap = null
        } else {
            fountainQrBitmap = withContext(Dispatchers.Default) {
                SecureMediaAndNfcManager.renderQrBitmap(activeFountainUri, 720)
            }
        }
    }

    // Gentle brightness boost (0.74f) while displaying Air-Gap QR fountain stream
    DisposableEffect(fountainFrames.isNotEmpty()) {
        val act = context as? Activity
        val prevBrightness = act?.window?.attributes?.screenBrightness ?: -1f
        if (fountainFrames.isNotEmpty() && act != null && prevBrightness < 0.74f) {
            runBestEffort {
                val lp = act.window.attributes
                lp.screenBrightness = 0.74f
                act.window.attributes = lp
            }
        }
        onDispose {
            if (act != null) {
                runBestEffort {
                    val lp = act.window.attributes
                    lp.screenBrightness = prevBrightness
                    act.window.attributes = lp
                }
            }
        }
    }

    if (showAirGapScanner) {
        QrCodeScannerOverlay(
            title = trEnNow("Air-Gap Optical Fountain-QR Tarayıcı", "Air-Gap Optical Fountain-QR Scanner"),
            continuousMode = true,
            statusSubtitle = scanProgressText,
            onQrScanned = { rawUri ->
                val uri = if (rawUri.trim().startsWith("piristu-qr://")) {
                    "shadow-qr://" + rawUri.trim().removePrefix("piristu-qr://")
                } else {
                    rawUri.trim()
                }
                if (uri.startsWith("shadow-qr://")) {
                    scope.launch {
                        val resp = withContext(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.ingestAirGapQrDroplet(uri)
                        }
                        val d = resp.optJSONObject("data")
                        val rank = d?.optInt("rank", 0) ?: 0
                        val total = d?.optInt("total_blocks", 0) ?: 0
                        val complete = d?.optBoolean("complete", false) ?: false
                        scanProgressText = trEnNow("Damlacık alındı: $rank / $total", "Droplets received: $rank / $total")
                        if (complete) {
                            showAirGapScanner = false
                            liveActionResult = trEnNow("Air-Gap QR paketi başarıyla çözüldü ve işlendi!", "Air-Gap QR bundle decoded and processed!")
                            onRefreshStatus()
                        }
                    }
                }
            },
            onDismiss = { showAirGapScanner = false },
        )
        return
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = trEnNow("PİRİSTU · KÜRESEL GÖZLEMCİ KALKANI", "PIRISTU · GLOBAL ADVERSARY SHIELD"),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )
        val netLabelTr = when {
            isGlobalZeroServer -> "Sıfır-Sunucu Küresel Ağ (${status.configuredEndpoints.size} uç)"
            status.isLiveNetwork -> "CANLI PQ-Noise TCP (${status.configuredEndpoints.size} uç)"
            else -> "Yerel Test Mixnet"
        }
        val netLabelEn = when {
            isGlobalZeroServer -> "Zero-Server Global Fabric (${status.configuredEndpoints.size} relays)"
            status.isLiveNetwork -> "LIVE PQ-Noise TCP (${status.configuredEndpoints.size} endpoints)"
            else -> "Local Loopback Mixnet"
        }
        Text(
            text = trEnNow("Ağ: $netLabelTr · DPI: ${status.activeDpiMode}", "Network: $netLabelEn · DPI: ${status.activeDpiMode}"),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.primary
        )

        // 0. Serverless Global Multi-Network Hub (Tor arti-client + I2P Hidden + Veilid + BEP-44 + Pluggable Transports!)
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(trEnNow("0. Sıfır-Sunucu Küresel Çoklu-Ağ & Sansür Köprüsü (Tor+I2P+Veilid+BEP44)", "0. Zero-Server Global Multi-Net & Censorship Bridges (Tor+I2P+Veilid+BEP44)"), fontWeight = FontWeight.Bold)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        "tor_only" to trEnNow("Tor 3-Hop (0 IP Sızıntısı)", "Tor 3-Hop (Zero IP Leak)"),
                        "balanced" to trEnNow("Tor + BEP-44 DHT", "Tor + BEP-44 DHT"),
                        "max_paranoia" to trEnNow("Çoklu-Ağ (Max)", "Multi-Plane (Max)"),
                    ).forEach { (id, lbl) ->
                        FilterChip(
                            selected = globalNetProfile == id,
                            onClick = { globalNetProfile = id },
                            label = { Text(lbl, style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf("direct" to trEnNow("Direkt", "Direct"), "snowflake" to "Snowflake", "webtunnel" to "WebTunnel", "obfs4" to "obfs4", "reality" to "REALITY").forEach { (id, lbl) ->
                        FilterChip(
                            selected = globalPtMode == id,
                            onClick = { globalPtMode = id },
                            label = { Text(lbl, style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                        )
                    }
                }
                OutlinedTextField(
                    value = bridgeLineInput,
                    onValueChange = { bridgeLineInput = it },
                    label = { Text(trEnNow("Köprü Satırı (obfs4/webtunnel/snowflake/reality)", "Bridge Line (obfs4/webtunnel/snowflake/reality)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            scope.launch {
                                val bridges = bridgeLineInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                // Unified persistent Tor/network cache directory matching ShadowAppRoot!
                                val netCacheDir = File(context.filesDir, "public_net_cache").absolutePath
                                val resp = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.enableGlobalZeroServerNet(
                                        profile = globalNetProfile,
                                        pluggableTransport = globalPtMode,
                                        bridgeLines = bridges,
                                        cacheDir = netCacheDir,
                                    )
                                }
                                globalNetStatusText = if (resp.optString("status") == "ok") {
                                    onRefreshStatus()
                                    trEnNow("✓ Sıfır-Sunucu Küresel Ağ ($globalNetProfile / $globalPtMode) etkinleştirildi!", "✓ Zero-Server Global Fabric ($globalNetProfile / $globalPtMode) enabled!")
                                } else {
                                    trEnNow("Hata: ${resp.optString("message")}", "Error: ${resp.optString("message")}")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Küresel Ağı Başlat", "Start Global Fabric")) }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val seq = (canaryProbeSeq++).toLong()
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    if (bridgeLineInput.isNotBlank()) ShadowCoreBridge.importBridgeLine(bridgeLineInput)
                                    else ShadowCoreBridge.runLiveCanaryProbe(seq)
                                }
                                globalNetStatusText = if (r.optString("status") == "ok") {
                                    onRefreshStatus()
                                    if (bridgeLineInput.isNotBlank()) trEnNow("✓ Köprü doğrulandı ve eklendi!", "✓ Bridge validated and added!")
                                    else trEnNow("✓ Canlı Kanarya Radar taraması tamamlandı!", "✓ Live Canary Radar scan completed!")
                                } else {
                                    trEnNow("Uyarı: ${r.optString("message")}", "Warning: ${r.optString("message")}")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(if (bridgeLineInput.isNotBlank()) trEnNow("Köprü Ekle", "Add Bridge") else trEnNow("Canlı Kanarya Tara", "Scan Live Canary")) }
                }
                globalNetStatusText?.let {
                    Text(it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        // 1. Bidirectional Air-Gapped Optical Fountain-QR Hardware Split
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(trEnNow("1. Çift-Yönlü Air-Gapped Optik Fountain-QR İzolasyonu", "1. Bidirectional Air-Gapped Optical Fountain-QR Isolation"), fontWeight = FontWeight.Bold)
                val friendlyRole = when (status.isolationRole) {
                    "OfflineAirGappedVault" -> trEnNow("Çevrimdışı Air-Gap Kasa", "Offline Air-Gap Vault")
                    "UntrustedOnlineCarrier" -> trEnNow("Online Taşıyıcı Röle", "Online Relay Carrier")
                    else -> trEnNow("Tek Cihaz (Standart)", "Single Device (Standard)")
                }
                Text(trEnNow("Aktif Mod: $friendlyRole", "Active Mode: $friendlyRole"), style = MaterialTheme.typography.bodySmall)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val pillPad = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                    OutlinedButton(onClick = { onSelectIsolationRole("all_in_one") }, contentPadding = pillPad) {
                        Text(trEnNow("Tek Cihaz", "Single Device"), maxLines = 1)
                    }
                    OutlinedButton(onClick = { onSelectIsolationRole("offline_vault") }, contentPadding = pillPad) {
                        Text(trEnNow("Air-Gap Kasa", "Air-Gap Vault"), maxLines = 1)
                    }
                    OutlinedButton(onClick = { onSelectIsolationRole("online_carrier") }, contentPadding = pillPad) {
                        Text(trEnNow("Online Röle", "Online Relay"), maxLines = 1)
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            scope.launch {
                                val frames = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.exportOfflineAirGapBundleKeepOutbox()
                                }
                                fountainFrames = frames
                                animIndex = 0
                                fountainPaused = false
                                liveActionResult = if (frames.isEmpty()) {
                                    trEnNow("Air-Gap giden kutusu boş — önce çevrimdışı modda mesaj gönderin.", "Air-Gap outbox is empty — queue an offline message first.")
                                } else {
                                    trEnNow("✓ ${frames.size} karelik korumalı Air-Gap QR akışı hazır.", "✓ Protected ${frames.size}-frame Air-Gap QR stream ready.")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("QR Yay", "Emit QR"), maxLines = 1) }
                    OutlinedButton(
                        onClick = { showAirGapScanner = true },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("QR Tara", "Scan QR"), maxLines = 1) }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val keyHex = withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.exportAirGapPairingKey() }
                                if (!keyHex.isNullOrBlank()) {
                                    airGapMacKeyHex = keyHex
                                    liveActionResult = trEnNow("32-Bayt Air-Gap MAC Anahtarı üretildi (Carrier cihaza aktarın).", "32-byte Air-Gap MAC key generated (transfer to Carrier device).")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("MAC Anahtarı Üret", "Generate MAC Key")) }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.confirmAirGapOutboxCleared() }
                                liveActionResult = if (r.optString("status") == "ok") trEnNow("✓ Aktarım onaylandı ve Air-Gap outbox temizlendi.", "✓ Transfer acknowledged and Air-Gap outbox cleared.") else r.optString("message")
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Aktarımı Onayla", "Acknowledge Transfer")) }
                }
                OutlinedTextField(
                    value = airGapMacKeyHex,
                    onValueChange = { airGapMacKeyHex = it },
                    label = { Text(trEnNow("Çift-Cihaz Air-Gap MAC Anahtarı (64-hex)", "Dual-Device Air-Gap MAC Key (64-hex)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (airGapMacKeyHex.trim().length == 64) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.importAirGapPairingKey(airGapMacKeyHex) }
                                liveActionResult = if (r.optString("status") == "ok") trEnNow("✓ Çift-Cihaz Air-Gap MAC Anahtarı eşlendi!", "✓ Dual-Device Air-Gap MAC key paired!") else r.optString("message")
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(trEnNow("MAC Anahtarını İçe Aktar (Carrier)", "Import MAC Key (Carrier)")) }
                }

                if (fountainFrames.isNotEmpty() && activeFountainUri != null) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Surface(
                            shape = RoundedCornerShape(20.dp),
                            color = Color.White,
                            shadowElevation = 4.dp,
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(244.dp)
                                    .padding(10.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                val bmp = fountainQrBitmap
                                if (bmp != null && !bmp.isRecycled) {
                                    Image(
                                        bitmap = bmp.asImageBitmap(),
                                        contentDescription = trEnNow("Air-Gap QR Damlacığı", "Air-Gap QR Droplet"),
                                        contentScale = ContentScale.Fit,
                                        filterQuality = FilterQuality.None,
                                        modifier = Modifier.size(224.dp),
                                    )
                                } else {
                                    CircularProgressIndicator(modifier = Modifier.size(32.dp))
                                }
                            }
                        }
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FilterChip(
                                selected = false,
                                onClick = {
                                    fountainPaused = true
                                    animIndex = (animIndex - 1 + fountainFrames.size) % fountainFrames.size
                                },
                                label = { Text(trEnNow("◀ Önceki", "◀ Prev"), style = MaterialTheme.typography.labelSmall) },
                            )
                            FilterChip(
                                selected = fountainPaused,
                                onClick = { fountainPaused = !fountainPaused },
                                label = { Text(if (fountainPaused) trEnNow("▶ Devam", "▶ Play") else trEnNow("⏸ Durdur", "⏸ Pause"), style = MaterialTheme.typography.labelSmall) },
                            )
                            FilterChip(
                                selected = false,
                                onClick = {
                                    fountainPaused = true
                                    animIndex = (animIndex + 1) % fountainFrames.size
                                },
                                label = { Text(trEnNow("Sonraki ▶", "Next ▶"), style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FilterChip(
                                selected = fountainDelayMs == 1400L,
                                onClick = { fountainDelayMs = 1400L },
                                label = { Text(trEnNow("Yavaş (1.4s)", "Slow (1.4s)"), style = MaterialTheme.typography.labelSmall) },
                            )
                            FilterChip(
                                selected = fountainDelayMs == 900L,
                                onClick = { fountainDelayMs = 900L },
                                label = { Text(trEnNow("Standart (0.9s)", "Standard (0.9s)"), style = MaterialTheme.typography.labelSmall) },
                            )
                            FilterChip(
                                selected = fountainDelayMs == 650L,
                                onClick = { fountainDelayMs = 650L },
                                label = { Text(trEnNow("Hızlı (0.65s)", "Fast (0.65s)"), style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                        Text(
                            text = trEnNow(
                                "Kare ${animIndex + 1}/${fountainFrames.size} · ${if (fountainPaused) "Duraklatıldı" else "${fountainDelayMs}ms"}",
                                "Frame ${animIndex + 1}/${fountainFrames.size} · ${if (fountainPaused) "Paused" else "${fountainDelayMs}ms"}"
                            ),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                }
            }
        }

        // 2. 5-Plane Verifiable (3, 5) AONT+Shamir Split & Canary Radar + 24h Timezone Flattening
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(trEnNow("2. 5-Ağ Doğrulanabilir VSS (3,5) AONT & Zaman Dilimi Düzleştirici", "2. 5-Plane Verifiable VSS (3,5) AONT & Timezone Flattener"), fontWeight = FontWeight.Bold)
                Text(
                    trEnNow("Sağlıklı Düzlemler (${status.healthyPlanes.size}/5): ${status.healthyPlanes.joinToString(" · ")}", "Healthy Planes (${status.healthyPlanes.size}/5): ${status.healthyPlanes.joinToString(" · ")}"),
                    style = MaterialTheme.typography.bodySmall
                )
                if (status.attackedPlanes.isNotEmpty()) {
                    Text(
                        trEnNow("KARANTİNADA (Zehirli/Saldırılı Ağ): ${status.attackedPlanes.joinToString(", ")}", "QUARANTINED (Poisoned/Attacked Plane): ${status.attackedPlanes.joinToString(", ")}"),
                        color = MaterialTheme.colorScheme.error,
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                FilterChip(
                    selected = fivePlaneEnabled,
                    onClick = {
                        fivePlaneEnabled = !fivePlaneEnabled
                        onToggleFivePlaneAont(fivePlaneEnabled)
                    },
                    label = { Text(trEnNow("5-Ağ (3,5) AONT Parçalamayı Aktifleştir", "Enable 5-Plane (3,5) AONT Splitting")) }
                )
                FilterChip(
                    selected = tzFlatteningEnabled,
                    onClick = {
                        tzFlatteningEnabled = !tzFlatteningEnabled
                        onToggleTimezoneFlattening(tzFlatteningEnabled)
                    },
                    label = { Text(trEnNow("24-Saat Zaman Dilimi Düzleştirme (Kuyruk: ${status.timezoneFlattenerQueued})", "24-Hour Timezone Flattening (Queued: ${status.timezoneFlattenerQueued})")) }
                )
            }
        }

        // 3. 4-Family KEM + 3x256b AEAD Cascade + Shannon OTP + SLH-DSA + Classic McEliece + DC-Net
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(trEnNow("3. 4-Matematiksel Aile, DC-Net & Canlı Kriptografik Doğrulama", "3. Quad-Assumption KEM, DC-Net & Live Crypto Self-Test"), fontWeight = FontWeight.Bold)
                Text(trEnNow("Kaskad: ${status.tripleAeadCascade}", "Cascade: ${status.tripleAeadCascade}"), style = MaterialTheme.typography.bodySmall)
                status.quadKemFamilies.forEach { fam -> Text("• $fam", style = MaterialTheme.typography.labelSmall) }
                Text(trEnNow("Kalan Yönlü Shannon OTP: ${status.totalOtpRemainingBytes} Bayt · Donanım Entropisi: ${status.externalEntropyInjections}", "Directional Shannon OTP Left: ${status.totalOtpRemainingBytes} B · HW Entropy: ${status.externalEntropyInjections}"), style = MaterialTheme.typography.bodySmall)
                Text(trEnNow("DC-Net Tur Sayısı: ${status.dcnetRoundsCompleted} · McEliece Doğrulandı: ${if (status.mcelieceCodeKemReady) "EVET" else "BEKLİYOR"}", "DC-Net Rounds: ${status.dcnetRoundsCompleted} · McEliece Verified: ${if (status.mcelieceCodeKemReady) "YES" else "PENDING"}"), style = MaterialTheme.typography.labelSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.runDcNetRound(4, 1, "DC-Net Anonim Test", System.currentTimeMillis())
                                }
                                liveActionResult = if (r.optString("status") == "ok") {
                                    onRefreshStatus()
                                    trEnNow("4-Üyeli Koşulsuz DC-Net Turu Başarıyla Doğrulandı (0 bozucu)!", "4-Member Unconditional DC-Net Round Verified (0 disruptors)!")
                                } else {
                                    trEnNow("DC-Net Hatası: ${r.optString("message")}", "DC-Net Error: ${r.optString("message")}")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text(trEnNow("DC-Net Turu Çalıştır", "Run DC-Net Round")) }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.runQuadHybridMcElieceSelfCheck()
                                }
                                liveActionResult = if (r.optString("status") == "ok") {
                                    onRefreshStatus()
                                    trEnNow("Classic McEliece + Quad-Hybrid (4 Aile) Doğrulandı!", "Classic McEliece + Quad-Hybrid (4 Families) Verified!")
                                } else {
                                    trEnNow("Doğrulama hatası: ${r.optString("message")}", "Verification error: ${r.optString("message")}")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text(trEnNow("McEliece Testi", "McEliece Self-Test")) }
                }
                liveActionResult?.let {
                    Text(it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // 4. Stegozoa / Conjure / LoRa RS-FEC + N=2048 RLWE-OMR + Anti-ENF / Anti-PRNU
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(trEnNow("4. Görünmez Taşıyıcılar, N=2048 RLWE-OMR & Adli Kalkan", "4. Covert Carriers, N=2048 RLWE-OMR & Forensic Shield"), fontWeight = FontWeight.Bold)
                Text(trEnNow("Taşıyıcılar: ${status.stegoCarriers.joinToString(" | ")}", "Carriers: ${status.stegoCarriers.joinToString(" | ")}"), style = MaterialTheme.typography.bodySmall)
                Text(trEnNow("• 128-bit+ PQ Tek-Sunuculu RLWE-OMR (<96 KiB Sıkıştırılmış PIR): ${if (status.rlweSingleServerPirReady) "HAZIR" else "TALEP ÜZERİNE"}", "• 128-bit+ PQ Single-Server RLWE-OMR (<96 KiB Compressed PIR): ${if (status.rlweSingleServerPirReady) "READY" else "ON DEMAND"}"), style = MaterialTheme.typography.labelSmall)
                Text(trEnNow("• Doğrulanmış Dizin Epoch: ${status.verifiedDirectoryEpoch} · TUF Sürüm: ${status.verifiedTufVersion}", "• Verified Directory Epoch: ${status.verifiedDirectoryEpoch} · TUF Version: ${status.verifiedTufVersion}"), style = MaterialTheme.typography.labelSmall)
                Text(
                    trEnNow(
                        "• Anti-ENF (27-Harmonik, Q≤28) + Anti-PRNU CMOS + Canary Filigran Temizleyici: ${status.watermarksNeutralizedCount} temizlendi",
                        "• Anti-ENF (27-Harmonic, Q≤28) + Anti-PRNU CMOS + Canary Watermark Scrubber: ${status.watermarksNeutralizedCount} neutralized"
                    ),
                    style = MaterialTheme.typography.labelSmall
                )
            }
        }

        // 5. Remote Emergency SLH-DSA Kill-Pill Guardian Manager (FAZ 5 + FAZ 6!)
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(trEnNow("5. Uzaktan SLH-DSA Ölüm Kapsülü (k-of-n Vasi Yönetimi)", "5. Remote SLH-DSA Kill-Pill (k-of-n Guardian Quorum)"), fontWeight = FontWeight.Bold)
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            val r = withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.getRemoteKillPillStatus() }
                            val d = r.optJSONObject("data")
                            if (d != null) {
                                val fullDigest = d.optString("target_digest_hex")
                                val fullVk = d.optString("self_dual_vk_b64")
                                killPillFullDigest = fullDigest.takeIf { it.isNotBlank() }
                                killPillFullVkB64 = fullVk.takeIf { it.isNotBlank() }
                                killPillStatusText = trEnNow(
                                    "Hedef Özet: ${fullDigest.take(24)}…\nKendi Vasi Anahtarınız: ${fullVk.take(36)}…\nAktif Vasi: ${d.optInt("guardian_count")} (Eşik k=${d.optInt("threshold_k")})",
                                    "Target Digest: ${fullDigest.take(24)}…\nYour Guardian Key: ${fullVk.take(36)}…\nActive Guardians: ${d.optInt("guardian_count")} (Threshold k=${d.optInt("threshold_k")})"
                                )
                            } else {
                                killPillStatusText = trEnNow("Durum alınamadı: ${r.optString("message")}", "Could not fetch status: ${r.optString("message")}")
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(trEnNow("Ölüm Kapsülü Hedef Özeti & Vasi Durumunu Göster", "Show Kill-Pill Digest & Guardian Status")) }
                killPillStatusText?.let {
                    Text(it, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                }
                if (killPillFullDigest != null || killPillFullVkB64 != null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        killPillFullDigest?.let { dig ->
                            OutlinedButton(
                                onClick = {
                                    ClipboardGuard.copySensitive(context, "killpill_digest", dig)
                                    killPillStatusText = trEnNow("✓ Tam hedef özeti panoya kopyalandı (30 sn).", "✓ Full target digest copied (auto-clears in 30s).")
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Özeti Kopyala", "Copy Digest"), maxLines = 1) }
                        }
                        killPillFullVkB64?.let { vk ->
                            OutlinedButton(
                                onClick = {
                                    ClipboardGuard.copySensitive(context, "killpill_vk", vk)
                                    killPillStatusText = trEnNow("✓ Tam Vasi DualVerifyingKey (Base64) kopyalandı (30 sn).", "✓ Full Guardian Key (Base64) copied (auto-clears in 30s).")
                                },
                                modifier = Modifier.weight(1f),
                            ) { Text(trEnNow("Vasi Anahtarı", "Copy Key"), maxLines = 1) }
                        }
                    }
                }
                OutlinedTextField(
                    value = killPillGuardianInput,
                    onValueChange = { killPillGuardianInput = it },
                    label = { Text(trEnNow("Vasi DualVerifyingKey (Base64, satır başına 1)", "Guardian DualVerifyingKey (Base64, 1 per line)")) },
                    minLines = 1,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = killPillThresholdInput,
                        onValueChange = { killPillThresholdInput = it.filter(Char::isDigit).take(2) },
                        label = { Text(trEnNow("Eşik k", "Threshold k")) },
                        singleLine = true,
                        modifier = Modifier.weight(0.5f),
                    )
                    Button(
                        onClick = {
                            scope.launch {
                                val keys = killPillGuardianInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                val k = killPillThresholdInput.toIntOrNull()?.coerceAtLeast(1) ?: 1
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.configureRemoteKillPillGuardians(keys, k)
                                }
                                killPillStatusText = if (r.optString("status") == "ok") {
                                    trEnNow("✓ ${keys.size} vasi (k=$k) kriptografik olarak kasa içine kaydedildi!", "✓ ${keys.size} guardians (k=$k) cryptographically stored in vault!")
                                } else {
                                    trEnNow("Hata: ${r.optString("message")}", "Error: ${r.optString("message")}")
                                }
                            }
                        },
                        enabled = killPillGuardianInput.isNotBlank(),
                        modifier = Modifier.weight(1.5f),
                    ) { Text(trEnNow("Vasileri Kaydet", "Save Guardians")) }
                }
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
    }
}
