package org.shadow.app.ui.omega

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiOmegaDefenseStatus
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.ui.components.QrCodeScannerOverlay

@Composable
fun OmegaDefenseScreen(
    status: UiOmegaDefenseStatus,
    onSelectIsolationRole: (String) -> Unit,
    onToggleTimezoneFlattening: (Boolean) -> Unit = {},
    onToggleFivePlaneAont: (Boolean) -> Unit = {},
    onRefreshStatus: () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    var fountainFrames by remember { mutableStateOf<List<String>>(emptyList()) }
    var animIndex by remember { mutableIntStateOf(0) }
    var tzFlatteningEnabled by remember { mutableStateOf(false) }
    var fivePlaneEnabled by remember(status.fivePlaneAontEnabled) { mutableStateOf(status.fivePlaneAontEnabled) }
    var showAirGapScanner by remember { mutableStateOf(false) }
    var scanProgressText by remember { mutableStateOf("Air-Gap QR akışına kamerayı tutun...") }
    var liveActionResult by remember { mutableStateOf<String?>(null) }

    // Serverless Global Multi-Network Hub state (FAZ 2 + FAZ 6!)
    var globalNetProfile by remember { mutableStateOf("balanced") }
    var globalPtMode by remember { mutableStateOf("direct") }
    var bridgeLineInput by remember { mutableStateOf("") }
    var globalNetStatusText by remember { mutableStateOf<String?>(null) }
    // Dual-Device Air-Gap Pairwise MAC Key & Remote Kill-Pill Guardian Manager (FAZ 5 + FAZ 6!)
    var airGapMacKeyHex by remember { mutableStateOf("") }
    var killPillStatusText by remember { mutableStateOf<String?>(null) }
    var killPillGuardianInput by remember { mutableStateOf("") }
    var killPillThresholdInput by remember { mutableStateOf("2") }

    // Animate optical QR fountain stream automatically at 5 FPS for camera scanning!
    LaunchedEffect(fountainFrames) {
        while (fountainFrames.isNotEmpty()) {
            delay(200L)
            animIndex = (animIndex + 1) % fountainFrames.size
        }
    }

    if (showAirGapScanner) {
        QrCodeScannerOverlay(
            title = "Air-Gap Optical Fountain-QR Tarayıcı",
            continuousMode = true,
            statusSubtitle = scanProgressText,
            onQrScanned = { uri ->
                if (uri.startsWith("shadow-qr://")) {
                    scope.launch {
                        val resp = withContext(ShadowDispatchers.CryptoIo) {
                            ShadowCoreBridge.ingestAirGapQrDroplet(uri)
                        }
                        val d = resp.optJSONObject("data")
                        val rank = d?.optInt("rank", 0) ?: 0
                        val total = d?.optInt("total_blocks", 0) ?: 0
                        val complete = d?.optBoolean("complete", false) ?: false
                        scanProgressText = "Damlacık alındı: $rank / $total"
                        if (complete) {
                            showAirGapScanner = false
                            liveActionResult = "Air-Gap QR paketi başarıyla çözüldü ve işlendi!"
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
            text = "PİRİSTU · KÜRESEL GÖZLEMCİ KALKANI",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )
        Text(
            text = "Ağ: ${if (status.isLiveNetwork) "CANLI PQ-Noise TCP (${status.configuredEndpoints.size} uç)" else "Yerel Test Mixnet"} · DPI: ${status.activeDpiMode}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.primary
        )

        // 0. Serverless Global Multi-Network Hub (Tor arti-client + I2P Hidden + Veilid + BEP-44 + Pluggable Transports!)
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("0. Sıfır-Sunucu Küresel Çoklu-Ağ & Sansür Köprüsü (Tor+I2P+Veilid+BEP44)", fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("stealth_max" to "Max Gizlilik (3/5)", "balanced" to "Dengeli (2/3)", "censor_escape" to "Sansür Aşma").forEach { (id, lbl) ->
                        FilterChip(
                            selected = globalNetProfile == id,
                            onClick = { globalNetProfile = id },
                            label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("direct" to "Direkt", "snowflake" to "Snowflake", "webtunnel" to "WebTunnel", "obfs4" to "obfs4", "reality" to "REALITY").forEach { (id, lbl) ->
                        FilterChip(
                            selected = globalPtMode == id,
                            onClick = { globalPtMode = id },
                            label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                OutlinedTextField(
                    value = bridgeLineInput,
                    onValueChange = { bridgeLineInput = it },
                    label = { Text("Köprü Satırı (obfs4/webtunnel/snowflake/reality)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            scope.launch {
                                val bridges = bridgeLineInput.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                val resp = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.enableGlobalZeroServerNet(globalNetProfile, globalPtMode, bridges)
                                }
                                globalNetStatusText = if (resp.optString("status") == "ok") {
                                    onRefreshStatus()
                                    "✓ Sıfır-Sunucu Küresel Ağ ($globalNetProfile / $globalPtMode) etkinleştirildi!"
                                } else {
                                    "Hata: ${resp.optString("message")}"
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text("Küresel Ağı Başlat") }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    if (bridgeLineInput.isNotBlank()) ShadowCoreBridge.importBridgeLine(bridgeLineInput)
                                    else ShadowCoreBridge.runLiveCanaryProbe()
                                }
                                globalNetStatusText = if (r.optString("status") == "ok") {
                                    onRefreshStatus()
                                    if (bridgeLineInput.isNotBlank()) "✓ Köprü doğrulandı ve eklendi!"
                                    else "✓ Canlı Kanarya Radar taraması tamamlandı!"
                                } else {
                                    "Uyarı: ${r.optString("message")}"
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text(if (bridgeLineInput.isNotBlank()) "Köprü Ekle" else "Canlı Kanarya Tara") }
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
                Text("1. Çift-Yönlü Air-Gapped Optik Fountain-QR İzolasyonu", fontWeight = FontWeight.Bold)
                Text("Aktif Mod: ${status.isolationRole}", style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(onClick = { onSelectIsolationRole("all_in_one") }) { Text("Tek Cihaz") }
                    OutlinedButton(onClick = { onSelectIsolationRole("offline_vault") }) { Text("Air-Gap Kasa") }
                    OutlinedButton(onClick = { onSelectIsolationRole("online_carrier") }) { Text("Online Röle") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            scope.launch {
                                fountainFrames = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.exportOfflineAirGapBundleKeepOutbox()
                                }
                                animIndex = 0
                                liveActionResult = "Korumalı Air-Gap paketi üretildi (onaylanana kadar outbox silinmez)."
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text("QR Akışı Yay") }
                    OutlinedButton(
                        onClick = { showAirGapScanner = true },
                        modifier = Modifier.weight(1f),
                    ) { Text("QR Akışı Tara") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val keyHex = withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.exportAirGapPairingKey() }
                                if (!keyHex.isNullOrBlank()) {
                                    airGapMacKeyHex = keyHex
                                    liveActionResult = "32-Bayt Air-Gap MAC Anahtarı üretildi (Carrier cihaza aktarın)."
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text("MAC Anahtarı Üret") }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.confirmAirGapOutboxCleared() }
                                liveActionResult = if (r.optString("status") == "ok") "✓ Aktarım onaylandı ve Air-Gap outbox temizlendi." else r.optString("message")
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) { Text("Aktarımı Onayla") }
                }
                OutlinedTextField(
                    value = airGapMacKeyHex,
                    onValueChange = { airGapMacKeyHex = it },
                    label = { Text("Çift-Cihaz Air-Gap MAC Anahtarı (64-hex)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (airGapMacKeyHex.trim().length == 64) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.importAirGapPairingKey(airGapMacKeyHex) }
                                liveActionResult = if (r.optString("status") == "ok") "✓ Çift-Cihaz Air-Gap MAC Anahtarı eşlendi!" else r.optString("message")
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("MAC Anahtarını İçe Aktar (Carrier)") }
                }

                if (fountainFrames.isNotEmpty()) {
                    val activeUri = fountainFrames[animIndex % fountainFrames.size]
                    val matrix = remember(activeUri) {
                        SecureMediaAndNfcManager.renderOpticalCodeMatrix(activeUri)
                    }
                    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                        Canvas(modifier = Modifier.size(196.dp)) {
                            val rows = matrix.size
                            val cols = if (rows > 0) matrix[0].size else 1
                            val cell = size.width / maxOf(rows, cols)
                            drawRect(Color.White, Offset.Zero, size)
                            for (y in 0 until rows) {
                                for (x in 0 until cols) {
                                    if (matrix[y][x]) {
                                        drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
                                    }
                                }
                            }
                        }
                        Text(
                            text = "Kare ${animIndex + 1}/${fountainFrames.size}: ${activeUri.take(44)}...",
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
                Text("2. 5-Ağ Doğrulanabilir VSS (3,5) AONT & Zaman Dilimi Düzleştirici", fontWeight = FontWeight.Bold)
                Text(
                    "Sağlıklı Düzlemler (${status.healthyPlanes.size}/5): ${status.healthyPlanes.joinToString(" · ")}",
                    style = MaterialTheme.typography.bodySmall
                )
                if (status.attackedPlanes.isNotEmpty()) {
                    Text(
                        "KARANTİNADA (Zehirli/Saldırılı Ağ): ${status.attackedPlanes.joinToString(", ")}",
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
                    label = { Text("5-Ağ (3,5) AONT Parçalamayı Aktifleştir") }
                )
                FilterChip(
                    selected = tzFlatteningEnabled,
                    onClick = {
                        tzFlatteningEnabled = !tzFlatteningEnabled
                        onToggleTimezoneFlattening(tzFlatteningEnabled)
                    },
                    label = { Text("24-Saat Zaman Dilimi Düzleştirme (Kuyruk: ${status.timezoneFlattenerQueued})") }
                )
            }
        }

        // 3. 4-Family KEM + 3x256b AEAD Cascade + Shannon OTP + SLH-DSA + Classic McEliece + DC-Net
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("3. 4-Matematiksel Aile, DC-Net & Canlı Kriptografik Doğrulama", fontWeight = FontWeight.Bold)
                Text("Kaskad: ${status.tripleAeadCascade}", style = MaterialTheme.typography.bodySmall)
                status.quadKemFamilies.forEach { fam -> Text("• $fam", style = MaterialTheme.typography.labelSmall) }
                Text("Kalan Yönlü Shannon OTP: ${status.totalOtpRemainingBytes} Bayt · Donanım Entropisi: ${status.externalEntropyInjections}", style = MaterialTheme.typography.bodySmall)
                Text("DC-Net Tur Sayısı: ${status.dcnetRoundsCompleted} · McEliece Doğrulandı: ${if (status.mcelieceCodeKemReady) "EVET" else "BEKLİYOR"}", style = MaterialTheme.typography.labelSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.runDcNetRound(4, 1, "DC-Net Anonim Test", System.currentTimeMillis())
                                }
                                liveActionResult = if (r.optString("status") == "ok") {
                                    onRefreshStatus()
                                    "4-Üyeli Koşulsuz DC-Net Turu Başarıyla Doğrulandı (0 bozucu)!"
                                } else {
                                    "DC-Net Hatası: ${r.optString("message")}"
                                }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text("DC-Net Turu Çalıştır") }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val r = withContext(ShadowDispatchers.CryptoIo) {
                                    ShadowCoreBridge.runQuadHybridMcElieceSelfCheck()
                                }
                                liveActionResult = if (r.optString("status") == "ok") {
                                    onRefreshStatus()
                                    "Classic McEliece + Quad-Hybrid (4 Aile) Doğrulandı!"
                                } else {
                                    "Doğrulama hatası: ${r.optString("message")}"
                                }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text("McEliece Testi") }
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
                Text("4. Görünmez Taşıyıcılar, N=2048 RLWE-OMR & Adli Kalkan", fontWeight = FontWeight.Bold)
                Text("Taşıyıcılar: ${status.stegoCarriers.joinToString(" | ")}", style = MaterialTheme.typography.bodySmall)
                Text("• 128-bit+ PQ Tek-Sunuculu RLWE-OMR (<96 KiB Sıkıştırılmış PIR): ${if (status.rlweSingleServerPirReady) "HAZIR" else "TALEP ÜZERİNE"}", style = MaterialTheme.typography.labelSmall)
                Text("• Doğrulanmış Dizin Epoch: ${status.verifiedDirectoryEpoch} · TUF Sürüm: ${status.verifiedTufVersion}", style = MaterialTheme.typography.labelSmall)
                Text("• Anti-ENF (Q=40) + Anti-PRNU CMOS + Canary Filigran Temizleyici: ${status.watermarksNeutralizedCount} temizlendi", style = MaterialTheme.typography.labelSmall)
            }
        }

        // 5. Remote Emergency SLH-DSA Kill-Pill Guardian Manager (FAZ 5 + FAZ 6!)
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("5. Uzaktan SLH-DSA Ölüm Kapsülü (k-of-n Vasi Yönetimi)", fontWeight = FontWeight.Bold)
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            val r = withContext(ShadowDispatchers.CryptoIo) { ShadowCoreBridge.getRemoteKillPillStatus() }
                            val d = r.optJSONObject("data")
                            killPillStatusText = if (d != null) {
                                "Hedef Özet: ${d.optString("target_digest_hex").take(24)}...\nKendi Vasi Anahtarınız (Base64): ${d.optString("self_dual_vk_b64").take(36)}...\nAktif Vasi: ${d.optInt("guardian_count")} (Eşik k=${d.optInt("threshold_k")})"
                            } else {
                                "Durum alınamadı: ${r.optString("message")}"
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Ölüm Kapsülü Hedef Özeti & Vasi Durumunu Göster") }
                killPillStatusText?.let {
                    Text(it, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                }
                OutlinedTextField(
                    value = killPillGuardianInput,
                    onValueChange = { killPillGuardianInput = it },
                    label = { Text("Vasi DualVerifyingKey (Base64, satır başına 1)") },
                    minLines = 1,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = killPillThresholdInput,
                        onValueChange = { killPillThresholdInput = it.filter(Char::isDigit).take(2) },
                        label = { Text("Eşik k") },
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
                                    "✓ ${keys.size} vasi (k=$k) kriptografik olarak kasa içine kaydedildi!"
                                } else {
                                    "Hata: ${r.optString("message")}"
                                }
                            }
                        },
                        enabled = killPillGuardianInput.isNotBlank(),
                        modifier = Modifier.weight(1.5f),
                    ) { Text("Vasileri Kaydet") }
                }
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
    }
}
