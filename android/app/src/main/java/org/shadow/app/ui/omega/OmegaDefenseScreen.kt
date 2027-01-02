package org.shadow.app.ui.omega

import org.shadow.app.ui.trEnNow

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import org.shadow.app.bridge.UiGlobalPlaneReport
import org.shadow.app.bridge.UiOmegaDefenseStatus
import org.shadow.app.hardware.OfflineDtnMeshManager
import org.shadow.app.hardware.RNodeLoraTransport
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.ClipboardGuard
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.MvtProbeSeverity
import org.shadow.app.security.MvtSpywareAuditReport
import org.shadow.app.security.PrivateSpaceShield
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.security.VaultSessionManager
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
    onRemoteKillPillExecuted: () -> Unit = {},
    onOpenAirGapCourier: (() -> Unit)? = null,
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
    var nymGatewayInput by remember { mutableStateOf("") }
    var veilidBootstrapInput by remember { mutableStateOf("") }
    var i2pGarlicRelayInput by remember { mutableStateOf("") }
    var socks5UdpProxyInput by remember { mutableStateOf("") }
    var delayedMinMsInput by remember { mutableStateOf("0") }
    var delayedMaxMsInput by remember { mutableStateOf("0") }
    var planeReports by remember { mutableStateOf<List<UiGlobalPlaneReport>>(emptyList()) }
    var globalNetStatusText by remember { mutableStateOf<String?>(null) }
    // Dual-Device Air-Gap Pairwise MAC Key & Carrier Paste Relay + Remote Kill-Pill Guardian Manager
    var airGapMacKeyHex by remember { mutableStateOf("") }
    var airGapRelayUrisInput by remember { mutableStateOf("") }
    var killPillStatusText by remember { mutableStateOf<String?>(null) }
    var killPillFullDigest by remember { mutableStateOf<String?>(null) }
    var killPillFullVkB64 by remember { mutableStateOf<String?>(null) }
    var killPillGuardianInput by remember { mutableStateOf("") }
    var killPillThresholdInput by remember { mutableStateOf("2") }
    var killPillSignTargetHex by remember { mutableStateOf("") }
    var killPillSignGuardianIdx by remember { mutableStateOf("0") }
    var killPillExistingB64 by remember { mutableStateOf("") }
    var killPillExecuteB64 by remember { mutableStateOf("") }

    val saveKillPillLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        val payload = killPillExecuteB64.trim().ifBlank { killPillExistingB64.trim() }
        if (uri != null && payload.isNotBlank()) {
            scope.launch {
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openOutputStream(uri)?.use { out ->
                            out.write(payload.toByteArray(Charsets.UTF_8))
                        }
                        true
                    }.getOrDefault(false)
                }
                killPillStatusText = if (ok) {
                    trEnNow("✓ İmzalı SLH-DSA Ölüm Kapsülü (.killpill) kaydedildi (${payload.length} kar.).", "✓ Signed SLH-DSA Kill-Pill (.killpill) saved (${payload.length} chars).")
                } else {
                    trEnNow("Ölüm Kapsülü dosyası kaydedilemedi.", "Could not save Kill-Pill file.")
                }
            }
        }
    }
    val loadCoSignKillPillLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val text = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use { inp ->
                            val raw = inp.readBytes()
                            if (raw.size <= 512 * 1024) String(raw, Charsets.UTF_8).trim() else null
                        }
                    }.getOrNull()
                }
                if (!text.isNullOrBlank()) {
                    killPillExistingB64 = text
                    killPillStatusText = trEnNow("✓ Ortak imza için Ölüm Kapsülü yüklendi (${text.length} kar.).", "✓ Kill-Pill loaded for co-signing (${text.length} chars).")
                } else {
                    killPillStatusText = trEnNow("Ölüm Kapsülü dosyası okunamadı.", "Could not read Kill-Pill file.")
                }
            }
        }
    }
    val loadExecKillPillLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val text = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use { inp ->
                            val raw = inp.readBytes()
                            if (raw.size <= 512 * 1024) String(raw, Charsets.UTF_8).trim() else null
                        }
                    }.getOrNull()
                }
                if (!text.isNullOrBlank()) {
                    killPillExecuteB64 = text
                    killPillStatusText = trEnNow("✓ Uygulanacak Ölüm Kapsülü yüklendi (${text.length} kar.).", "✓ Kill-Pill loaded for verification (${text.length} chars).")
                } else {
                    killPillStatusText = trEnNow("Ölüm Kapsülü dosyası okunamadı.", "Could not read Kill-Pill file.")
                }
            }
        }
    }
    // Off-Grid Blackout DTN Mesh & RNode LoRa KISS TNC
    var dtnRunning by remember { mutableStateOf(OfflineDtnMeshManager.isRunning()) }
    var dtnPeersCsv by remember { mutableStateOf("") }
    var dtnPayloadText by remember { mutableStateOf("") }
    var dtnStatusText by remember { mutableStateOf<String?>(null) }
    var loraHostPort by remember { mutableStateOf("127.0.0.1:8001") }
    var loraChannelKeyHex by remember { mutableStateOf("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff") }
    var loraTestText by remember { mutableStateOf("AIRGAP-LORA-SOS") }
    var loraStatusText by remember { mutableStateOf<String?>(null) }
    var mvtReport by remember { mutableStateOf<MvtSpywareAuditReport?>(null) }
    var mvtBusy by remember { mutableStateOf(false) }
    val profileIsolation = remember { PrivateSpaceShield.inspect(context) }

    LaunchedEffect(Unit) {
        planeReports = withContext(ShadowDispatchers.CryptoIo) {
            ShadowCoreBridge.fetchGlobalPlaneReports()
        }
        mvtReport = DeviceSecurityShield.runMvtSpywareSelfAuditAsync(context)
    }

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
                val uri = StealthStorageConfig.normalizeQrDropletUri(rawUri)
                if (uri.startsWith(StealthStorageConfig.legacyQrPrefix)) {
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
            text = trEnNow("${StealthStorageConfig.brandName().uppercase()} · KÜRESEL GÖZLEMCİ KALKANI", "${StealthStorageConfig.brandName().uppercase()} · GLOBAL ADVERSARY SHIELD"),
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

        // Phase 5 & 6 — Anti-Pegasus MVT Local Spyware Self-Audit HUD + OS Profile Hardware Isolation + 2-Device Courier
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    trEnNow("Anti-Pegasus Öz-Denetim (MVT) & OS Profil İzolasyonu", "Anti-Pegasus Self-Audit (MVT) & OS Profile Isolation"),
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = "${profileIsolation.label} (API ${profileIsolation.apiLevel})",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold,
                    color = if (profileIsolation.isHardwareProfileIsolated) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = profileIsolation.guidance,
                    style = MaterialTheme.typography.labelSmall,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { PrivateSpaceShield.openProfileIsolationSettings(context) },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(
                            if (profileIsolation.supportsPrivateSpace) trEnNow("Özel Alan Ayarları", "Private Space Settings")
                            else trEnNow("Profil Ayarları", "Profile Settings"),
                            style = MaterialTheme.typography.labelSmall,
                            maxLines = 1,
                        )
                    }
                    Button(
                        enabled = !mvtBusy,
                        onClick = {
                            mvtBusy = true
                            ShadowDebugTrace.ui("OmegaDefenseScreen", "run_mvt_self_audit")
                            scope.launch {
                                mvtReport = DeviceSecurityShield.runMvtSpywareSelfAuditAsync(context)
                                mvtBusy = false
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(
                            if (mvtBusy) trEnNow("Taranıyor...", "Scanning...")
                            else trEnNow("MVT Denetimi Yenile", "Re-Run MVT Audit"),
                            style = MaterialTheme.typography.labelSmall,
                            maxLines = 1,
                        )
                    }
                }
                mvtReport?.let { rep ->
                    Text(
                        text = trEnNow(
                            "Risk Skoru: ${rep.overallRiskScore}/100 · pKVM/AVF=${if (rep.pkvmSupported) "VAR" else "YOK"} · Kritik Sinyal=${rep.hasCriticalCompromiseSignal}",
                            "Risk Score: ${rep.overallRiskScore}/100 · pKVM/AVF=${if (rep.pkvmSupported) "YES" else "NO"} · Critical Signal=${rep.hasCriticalCompromiseSignal}"
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = if (rep.hasCriticalCompromiseSignal) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                    )
                    rep.probes.forEach { probe ->
                        val iconTag = when (probe.severity) {
                            MvtProbeSeverity.PASS -> "✓"
                            MvtProbeSeverity.WARN -> "⚠"
                            MvtProbeSeverity.FAIL -> "✖"
                            MvtProbeSeverity.INFO -> "•"
                        }
                        val tint = when (probe.severity) {
                            MvtProbeSeverity.PASS -> MaterialTheme.colorScheme.primary
                            MvtProbeSeverity.WARN -> Color(0xFFF59E0B)
                            MvtProbeSeverity.FAIL -> MaterialTheme.colorScheme.error
                            MvtProbeSeverity.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
                        }
                        Text(
                            text = "$iconTag ${probe.title}: ${probe.detail}",
                            style = MaterialTheme.typography.labelSmall,
                            color = tint,
                        )
                    }
                    Text(
                        text = trEnNow(
                            "Dürüst Güvenlik Notu: Hiçbir kullanıcı-alanı uygulaması çekirdek (EL1) zero-click Pegasus saldırısını %100 engelleyemez. Mutlak koruma için aşağıdaki 2-Cihaz Air-Gap Optik Kurye akışını kullanın.",
                            "Honest Security Note: No user-space app can stop a full EL1 kernel zero-click Pegasus implant. For absolute key isolation, use the 2-Device Air-Gap Optical Courier below."
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (onOpenAirGapCourier != null) {
                    Button(
                        onClick = onOpenAirGapCourier,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(trEnNow("2-Cihaz Air-Gap Optik Kurye İstasyonunu Aç", "Open 2-Device Air-Gap Optical Courier Station"))
                    }
                }
            }
        }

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
                        "custom" to trEnNow("5-Hop Küme", "5-Hop Cluster"),
                        "hybrid" to trEnNow("Hibrit 5-Düzlem", "Hybrid 5-Plane"),
                    ).forEach { (id, lbl) ->
                        FilterChip(
                            selected = globalNetProfile == id,
                            onClick = {
                                globalNetProfile = id
                                ShadowDebugTrace.ui("OmegaDefenseScreen", "select_global_profile", "profile=$id")
                            },
                            label = { Text(lbl, style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf("direct" to trEnNow("Direkt", "Direct"), "snowflake" to "Snowflake", "webtunnel" to "WebTunnel", "conjure" to "Conjure", "obfs4" to "obfs4", "reality" to "REALITY").forEach { (id, lbl) ->
                        FilterChip(
                            selected = globalPtMode == id,
                            onClick = {
                                globalPtMode = id
                                ShadowDebugTrace.ui("OmegaDefenseScreen", "select_pt_mode", "pt=$id")
                            },
                            label = { Text(lbl, style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                        )
                    }
                }
                OutlinedTextField(
                    value = bridgeLineInput,
                    onValueChange = { bridgeLineInput = it },
                    label = { Text(trEnNow("Köprü Satırı (obfs4/webtunnel/snowflake/conjure/reality)", "Bridge Line (obfs4/webtunnel/snowflake/conjure/reality)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = veilidBootstrapInput,
                    onValueChange = { veilidBootstrapInput = it },
                    label = { Text(trEnNow("Veilid WSS/WS Uç (opsiyonel)", "Veilid WSS/WS Endpoint (optional)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = i2pGarlicRelayInput,
                    onValueChange = { i2pGarlicRelayInput = it },
                    label = { Text(trEnNow("I2P Garlic Röle (ws/wss, opsiyonel)", "I2P Garlic Relay (ws/wss, optional)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = nymGatewayInput,
                    onValueChange = { nymGatewayInput = it },
                    label = { Text(trEnNow("Nym Ağ Geçidi URI (ws/wss, opsiyonel)", "Nym Gateway URI (ws/wss, optional)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = socks5UdpProxyInput,
                        onValueChange = { socks5UdpProxyInput = it },
                        label = { Text("SOCKS5 UDP Proxy") },
                        singleLine = true,
                        modifier = Modifier.weight(1.4f),
                    )
                    OutlinedTextField(
                        value = delayedMinMsInput,
                        onValueChange = { delayedMinMsInput = it.filter(Char::isDigit).take(6) },
                        label = { Text("Delay Min") },
                        singleLine = true,
                        modifier = Modifier.weight(0.8f),
                    )
                    OutlinedTextField(
                        value = delayedMaxMsInput,
                        onValueChange = { delayedMaxMsInput = it.filter(Char::isDigit).take(6) },
                        label = { Text("Delay Max") },
                        singleLine = true,
                        modifier = Modifier.weight(0.8f),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            ShadowDebugTrace.ui("OmegaDefenseScreen", "start_global_fabric", "profile=$globalNetProfile pt=$globalPtMode")
                            scope.launch {
                                val bridges = bridgeLineInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                val veilids = veilidBootstrapInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                val i2ps = i2pGarlicRelayInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                val netCacheDir = File(StealthStorageConfig.vaultDir(context), "public_net_cache").absolutePath
                                val resp = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.enableGlobalZeroServerNetExtended(
                                        profile = globalNetProfile,
                                        pluggableTransport = globalPtMode,
                                        bridgeLines = bridges,
                                        nymGatewayUri = nymGatewayInput.trim().ifBlank { null },
                                        veilidBootstraps = veilids,
                                        i2pGarlicRelays = i2ps,
                                        socks5UdpProxy = socks5UdpProxyInput.trim().ifBlank { null },
                                        delayedReleaseMinMs = delayedMinMsInput.toLongOrNull() ?: 0L,
                                        delayedReleaseMaxMs = delayedMaxMsInput.toLongOrNull() ?: 0L,
                                        cacheDir = netCacheDir,
                                    )
                                }
                                planeReports = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.fetchGlobalPlaneReports()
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
                                planeReports = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.fetchGlobalPlaneReports()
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
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            planeReports = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.fetchGlobalPlaneReports()
                            }
                            onRefreshStatus()
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(trEnNow("5-Düzlem Canlı Telemetriyi Yenile", "Refresh 5-Plane Live Telemetry")) }
                if (planeReports.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        planeReports.forEach { p ->
                            Text(
                                text = "• ${p.displayName}: ${p.stateLabel} · TX=${p.sharesSent} RX=${p.sharesReceived} Purge=${p.circuitPurges}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = if (p.isReady) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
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
                                if (frames.isNotEmpty()) {
                                    airGapRelayUrisInput = frames.joinToString("\n")
                                }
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
                OutlinedTextField(
                    value = airGapRelayUrisInput,
                    onValueChange = { airGapRelayUrisInput = it },
                    label = { Text(trEnNow("Air-Gap QR Damlacıkları (satır başına 1 URI)", "Air-Gap QR Droplets (1 URI per line)")) },
                    minLines = 1,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val uris = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.exportAirGapQrFountain(48)
                                }
                                fountainFrames = uris
                                animIndex = 0
                                if (uris.isNotEmpty()) {
                                    airGapRelayUrisInput = uris.joinToString("\n")
                                    liveActionResult = trEnNow("✓ ${uris.size} tekil Fountain-QR damlacığı üretildi.", "✓ Generated ${uris.size} single Fountain-QR droplets.")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Tekil QR", "Single QR"), maxLines = 1) }
                    OutlinedButton(
                        enabled = airGapRelayUrisInput.isNotBlank(),
                        onClick = {
                            scope.launch {
                                val inUris = airGapRelayUrisInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                val replyUris = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.relayAirGapBundleAsCarrier(inUris)
                                }
                                if (replyUris.isNotEmpty()) {
                                    fountainFrames = replyUris
                                    animIndex = 0
                                    airGapRelayUrisInput = replyUris.joinToString("\n")
                                    liveActionResult = trEnNow("✓ Online Carrier paketi ağa iletti ve ${replyUris.size} yanıt QR karesi üretti!", "✓ Online Carrier relayed bundle & produced ${replyUris.size} reply QR frames!")
                                } else {
                                    liveActionResult = trEnNow("Carrier aktarım hatası (rolü Online Röle yapın ve MAC eşleştirin).", "Carrier relay failed (set Online Relay role & match MAC key).")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Carrier Röle", "Carrier Relay"), maxLines = 1) }
                    OutlinedButton(
                        enabled = airGapRelayUrisInput.isNotBlank(),
                        onClick = {
                            scope.launch {
                                val inUris = airGapRelayUrisInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.ingestCarrierAirGapBundle(inUris)
                                }
                                if (r.optString("status") == "ok") {
                                    val ev = r.optJSONObject("data")?.optInt("ingested_events", 0) ?: 0
                                    onRefreshStatus()
                                    liveActionResult = trEnNow("✓ Carrier yanıtı çevrimdışı kasaya işlendi ($ev olay)!", "✓ Carrier reply ingested into offline vault ($ev events)!")
                                } else {
                                    liveActionResult = r.optString("message", "Ingest error")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Yanıtı Al", "Ingest Reply"), maxLines = 1) }
                }

                liveActionResult?.let {
                    Text(it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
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
                // Guardian Sign / Co-Sign Kill-Pill Order (`signRemoteKillPillOrder`)
                OutlinedTextField(
                    value = killPillSignTargetHex,
                    onValueChange = { killPillSignTargetHex = it },
                    label = { Text(trEnNow("İmzalanacak Hedef Özet (64-hex)", "Target Digest to Sign (64-hex)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = killPillSignGuardianIdx,
                        onValueChange = { killPillSignGuardianIdx = it.filter(Char::isDigit).take(2) },
                        label = { Text(trEnNow("Vasi #", "Idx")) },
                        singleLine = true,
                        modifier = Modifier.weight(0.5f),
                    )
                    if (killPillExistingB64.length > 512) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surface,
                            modifier = Modifier.weight(1.5f),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    trEnNow("✓ Kapsül hazır (${killPillExistingB64.length} kar.)", "✓ Pill loaded (${killPillExistingB64.length} chars)"),
                                    style = MaterialTheme.typography.labelSmall,
                                    modifier = Modifier.weight(1f),
                                )
                                OutlinedButton(
                                    onClick = { killPillExistingB64 = "" },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                ) { Text(trEnNow("Sil", "Clear"), style = MaterialTheme.typography.labelSmall) }
                            }
                        }
                    } else {
                        OutlinedTextField(
                            value = killPillExistingB64,
                            onValueChange = { killPillExistingB64 = it },
                            label = { Text(trEnNow("Mevcut Kapsül Base64 (ortak imza)", "Existing Pill Base64 (co-sign)")) },
                            singleLine = true,
                            modifier = Modifier.weight(1.5f),
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            loadCoSignKillPillLauncher.launch(arrayOf("*/*"))
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Dosyadan Yükle (Ortak)", "Load Co-Sign File"), maxLines = 1) }
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            val txt = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                            if (txt.isNotBlank()) {
                                killPillExistingB64 = txt
                                killPillStatusText = trEnNow("✓ Panodan ortak imza kapsülü alındı (${txt.length} kar.).", "✓ Pasted co-sign pill (${txt.length} chars).")
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Panodan Yapıştır", "Paste Co-Sign"), maxLines = 1) }
                }
                OutlinedButton(
                    enabled = killPillSignTargetHex.trim().length == 64,
                    onClick = {
                        ShadowDebugTrace.ui("OmegaDefenseScreen", "sign_kill_pill_order")
                        scope.launch {
                            val idx = killPillSignGuardianIdx.toIntOrNull() ?: 0
                            val r = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.signRemoteKillPillOrder(
                                    targetDigestHex = killPillSignTargetHex.trim(),
                                    guardianIndex = idx,
                                    existingPillB64 = killPillExistingB64.trim().ifBlank { null },
                                )
                            }
                            if (r.optString("status") == "ok") {
                                val d = r.optJSONObject("data")
                                val pillB64 = d?.optString("kill_pill_b64").orEmpty()
                                val sigCnt = d?.optInt("signature_count", 1) ?: 1
                                killPillExistingB64 = pillB64
                                killPillExecuteB64 = pillB64
                                ClipboardGuard.copySensitive(context, "killpill_signed_order", pillB64)
                                killPillStatusText = trEnNow(
                                    "✓ SLH-DSA Ölüm Kapsülü imzalandı ($sigCnt imza) ve panoya kopyalandı!",
                                    "✓ SLH-DSA Kill-Pill signed ($sigCnt signatures) & copied to clipboard!"
                                )
                            } else {
                                killPillStatusText = r.optString("message", "Sign error")
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(trEnNow("Vasi Olarak Ölüm Kapsülü İmzala / Ortak İmzala", "Sign / Co-Sign Kill-Pill as Guardian")) }
                if (killPillExecuteB64.isNotBlank() || killPillExistingB64.isNotBlank()) {
                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            saveKillPillLauncher.launch(if (StealthStorageConfig.isChameleonBuild) "order.kp" else "piristu-order.killpill")
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(trEnNow("İmzalı Kapsülü Dosyaya Kaydet (.killpill)", "Save Signed Pill (.killpill)")) }
                }

                // Execute Received Kill-Pill Order (`processRemoteKillPill`)
                if (killPillExecuteB64.length > 512) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surface,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                trEnNow("✓ Alınan Ölüm Kapsülü hazır (${killPillExecuteB64.length} kar.)", "✓ Received Kill-Pill ready (${killPillExecuteB64.length} chars)"),
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedButton(
                                onClick = { killPillExecuteB64 = "" },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                            ) { Text(trEnNow("Sil", "Clear"), style = MaterialTheme.typography.labelSmall) }
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = killPillExecuteB64,
                        onValueChange = { killPillExecuteB64 = it },
                        label = { Text(trEnNow("Alınan İmzalı Ölüm Kapsülü (Base64)", "Received Signed Kill-Pill (Base64)")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            loadExecKillPillLauncher.launch(arrayOf("*/*"))
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Kapsül Dosyası Yükle", "Load Pill File"), maxLines = 1) }
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            val txt = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                            if (txt.isNotBlank()) {
                                killPillExecuteB64 = txt
                                killPillStatusText = trEnNow("✓ Panodan Ölüm Kapsülü alındı (${txt.length} kar.).", "✓ Pasted Kill-Pill (${txt.length} chars).")
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Panodan Yapıştır", "Paste Pill"), maxLines = 1) }
                }
                OutlinedButton(
                    enabled = killPillExecuteB64.isNotBlank(),
                    onClick = {
                        ShadowDebugTrace.ui("OmegaDefenseScreen", "process_kill_pill")
                        scope.launch {
                            val r = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.processRemoteKillPill(killPillExecuteB64.trim())
                            }
                            if (r.optString("status") == "ok" && r.optJSONObject("data")?.optBoolean("wiped", false) == true) {
                                killPillStatusText = trEnNow("☠️ k-of-n SLH-DSA Ölüm Kapsülü doğrulandı — kasa imha edildi!", "☠️ k-of-n SLH-DSA Kill-Pill verified — vault shredded!")
                                onRemoteKillPillExecuted()
                            } else {
                                killPillStatusText = trEnNow("Kapsül reddedildi: ${r.optString("message")}", "Kill-Pill rejected: ${r.optString("message")}")
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(trEnNow("Ölüm Kapsülünü Doğrula & Uygula", "Verify & Execute Kill-Pill")) }
            }
        }

        // 6. Off-Grid Blackout DTN Mesh & RNode LoRa KISS TNC Radio Transport
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(trEnNow("6. İnternetsiz Karartma DTN Mesh & RNode LoRa KISS Radyo", "6. Off-Grid Blackout DTN Mesh & RNode LoRa KISS Radio"), fontWeight = FontWeight.Bold)
                Text(
                    trEnNow(
                        "DTN Durumu: ${if (dtnRunning) "AKTİF" else "KAPALI"} · Wi-Fi Direct: ${if (OfflineDtnMeshManager.isWifiDirectActive()) "AÇIK (${OfflineDtnMeshManager.wifiDirectPeerCount()} eş)" else "KAPALI"} · Gönderilen=${OfflineDtnMeshManager.txCount()} · Alınan=${OfflineDtnMeshManager.rxCount()}",
                        "DTN State: ${if (dtnRunning) "ACTIVE" else "OFF"} · Wi-Fi Direct: ${if (OfflineDtnMeshManager.isWifiDirectActive()) "ON (${OfflineDtnMeshManager.wifiDirectPeerCount()} peers)" else "OFF"} · TX=${OfflineDtnMeshManager.txCount()} · RX=${OfflineDtnMeshManager.rxCount()}"
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                )
                OutlinedTextField(
                    value = dtnPeersCsv,
                    onValueChange = { dtnPeersCsv = it },
                    label = { Text(trEnNow("Yerel Mesh Eşleri (host:port, virgülle, opsiyonel)", "Local Mesh Peers (host:port CSV, optional)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = dtnPayloadText,
                    onValueChange = { dtnPayloadText = it },
                    label = { Text(trEnNow("DTN Test Yükü (boşsa çevrimdışı kuyruk yayınlanır)", "DTN Test Payload (empty = broadcast offline outbox)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            if (dtnRunning) {
                                OfflineDtnMeshManager.stop()
                                dtnRunning = false
                                dtnStatusText = trEnNow("DTN Mesh dinleyicisi durduruldu.", "DTN Mesh listener stopped.")
                            } else {
                                OfflineDtnMeshManager.configurePeerTargets(dtnPeersCsv)
                                OfflineDtnMeshManager.start(scope, context = context, enableWifiDirect = true)
                                dtnRunning = OfflineDtnMeshManager.isRunning()
                                dtnStatusText = trEnNow("✓ DTN Mesh (MulticastLock + Wi-Fi Direct + Dönen Anahtarlı Çerçeve) aktif!", "✓ DTN Mesh (MulticastLock + Wi-Fi Direct + Rotating Keyed Frames) active!")
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(if (dtnRunning) trEnNow("DTN Durdur", "Stop DTN") else trEnNow("DTN Başlat", "Start DTN")) }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                OfflineDtnMeshManager.configurePeerTargets(dtnPeersCsv)
                                val payloadB64 = if (dtnPayloadText.isNotBlank()) {
                                    android.util.Base64.encodeToString(dtnPayloadText.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
                                } else ""
                                val exp = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.exportDtnMeshBundle(payloadB64)
                                }
                                val b64 = exp.optJSONObject("data")?.optString("bundle_b64").orEmpty()
                                if (exp.optString("status") == "ok" && b64.isNotBlank()) {
                                    val raw = android.util.Base64.decode(b64, android.util.Base64.NO_WRAP)
                                    val ok = withContext(Dispatchers.IO) {
                                        OfflineDtnMeshManager.broadcastBundleBytes(raw)
                                    }
                                    dtnStatusText = if (ok) {
                                        trEnNow("✓ ${raw.size} B şifreli DTN paketi yerel mesh'e yayınlandı!", "✓ Broadcast ${raw.size} B encrypted DTN bundle to local mesh!")
                                    } else {
                                        trEnNow("DTN UDP yayını başarısız.", "DTN UDP broadcast failed.")
                                    }
                                } else {
                                    dtnStatusText = exp.optString("message", "DTN export failed")
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("DTN Yayınla", "Broadcast DTN")) }
                }
                dtnStatusText?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                }

                // RNode LoRa RS-FEC KISS TNC Driver
                OutlinedTextField(
                    value = loraHostPort,
                    onValueChange = { loraHostPort = it },
                    label = { Text(trEnNow("RNode TCP-KISS Adresi (host:port)", "RNode TCP-KISS Endpoint (host:port)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = loraChannelKeyHex,
                    onValueChange = { loraChannelKeyHex = it },
                    label = { Text(trEnNow("LoRa Mesh Kanal Anahtarı (64-hex)", "LoRa Mesh Channel Key (64-hex)")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = loraTestText,
                    onValueChange = { loraTestText = it },
                    label = { Text(trEnNow("LoRa RS-FEC KISS Test Mesajı", "LoRa RS-FEC KISS Test Message")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val usbDevs = RNodeLoraTransport.listAttachedUsbRNodeDevices(context)
                            loraStatusText = if (usbDevs.isEmpty()) {
                                trEnNow("USB-OTG RNode bulunamadı — TCP-KISS TNC ($loraHostPort) kullanılabilir.", "No USB-OTG RNode found — TCP-KISS TNC ($loraHostPort) ready.")
                            } else {
                                trEnNow("Bulunan USB RNode: ${usbDevs.joinToString(", ")}", "Detected USB RNode: ${usbDevs.joinToString(", ")}")
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("USB RNode Tara", "Scan USB RNode")) }
                    Button(
                        enabled = loraChannelKeyHex.trim().length == 64 && loraTestText.isNotBlank(),
                        onClick = {
                            scope.launch {
                                val parts = loraHostPort.trim().split(":")
                                val host = parts.getOrNull(0).orEmpty().ifBlank { "127.0.0.1" }
                                val port = parts.getOrNull(1)?.toIntOrNull() ?: 8001
                                val res = withContext(Dispatchers.IO) {
                                    RNodeLoraTransport.roundtripTcpKissFrames(
                                        host = host,
                                        port = port,
                                        payloadBytes = loraTestText.toByteArray(Charsets.UTF_8),
                                        meshChannelKeyHex = loraChannelKeyHex.trim(),
                                    )
                                }
                                loraStatusText = res.fold(
                                    onSuccess = { recovered ->
                                        val txt = String(recovered, Charsets.UTF_8)
                                        trEnNow("✓ LoRa RS-FEC + KISS doğrulandı: \"$txt\" (${recovered.size} B)", "✓ LoRa RS-FEC + KISS verified: \"$txt\" (${recovered.size} B)")
                                    },
                                    onFailure = { err ->
                                        trEnNow("LoRa KISS TNC hatası: ${err.message}", "LoRa KISS TNC error: ${err.message}")
                                    }
                                )
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("LoRa KISS Test", "LoRa KISS Test")) }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = loraChannelKeyHex.trim().length == 64,
                        onClick = {
                            scope.launch {
                                val parts = loraHostPort.trim().split(":")
                                val host = parts.getOrNull(0)?.takeIf { it.isNotBlank() }
                                val port = parts.getOrNull(1)?.toIntOrNull() ?: 8001
                                val res = withContext(ShadowDispatchers.NetworkSyncIo) {
                                    RNodeLoraTransport.sendQueuedMessagesOverLora(
                                        context = context,
                                        tcpHost = host,
                                        tcpPort = port,
                                        meshChannelKeyHex = loraChannelKeyHex.trim(),
                                    )
                                }
                                loraStatusText = res.fold(
                                    onSuccess = { bytes ->
                                        trEnNow("✓ Kuyruktaki sohbet mesajları LoRa ile iletildi ($bytes B KISS)", "✓ Queued chat messages transmitted over LoRa ($bytes B KISS)")
                                    },
                                    onFailure = { err ->
                                        trEnNow("LoRa kuyruk gönderimi: ${err.message}", "LoRa queue TX: ${err.message}")
                                    }
                                )
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(trEnNow("Kuyruğu LoRa Gönder", "Send Queue via LoRa")) }
                    OutlinedButton(
                        enabled = loraChannelKeyHex.trim().length == 64,
                        onClick = {
                            if (RNodeLoraTransport.isInboundListenerRunning()) {
                                RNodeLoraTransport.stopLoraInboundListener()
                                loraStatusText = trEnNow("LoRa dinleyici durduruldu.", "LoRa inbound listener stopped.")
                            } else {
                                val parts = loraHostPort.trim().split(":")
                                val host = parts.getOrNull(0)?.takeIf { it.isNotBlank() }
                                val port = parts.getOrNull(1)?.toIntOrNull() ?: 8001
                                RNodeLoraTransport.startLoraInboundListener(
                                    context = context,
                                    scope = scope,
                                    tcpHost = host,
                                    tcpPort = port,
                                    meshChannelKeyHex = loraChannelKeyHex.trim(),
                                )
                                loraStatusText = trEnNow("✓ LoRa USB-OTG / TCP-KISS gelen mesaj dinleyici aktif!", "✓ LoRa USB-OTG / TCP-KISS inbound listener active!")
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(if (RNodeLoraTransport.isInboundListenerRunning()) trEnNow("LoRa Dinleyici Durdur", "Stop LoRa RX") else trEnNow("LoRa Dinle", "Listen LoRa RX")) }
                }
                loraStatusText?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                }
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
    }
}
