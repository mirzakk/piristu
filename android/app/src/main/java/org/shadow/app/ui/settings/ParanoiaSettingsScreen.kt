package org.shadow.app.ui.settings

import org.shadow.app.ui.trEnNow

import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import org.json.JSONObject
import org.shadow.app.bridge.LiveBoxEndpointConfig
import org.shadow.app.bridge.LiveMixNodeEndpointConfig
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.bridge.UiMemlockStatus
import org.shadow.app.bridge.UiNetworkHud
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.PrivateSpaceShield
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.ui.LocalShadowLang
import org.shadow.app.ui.camouflage.CamouflagePracticeDialog
import org.shadow.app.ui.camouflage.CamouflageSetupWizardDialog
import org.shadow.app.ui.theme.ShadowColors
import org.shadow.app.ui.trEn
import org.shadow.app.ui.trEnLang

/**
 * Full Production Expert Network, 5-Hop Mixnode Cluster, Multi-Replica `shadow-box`,
 * `shadow-delegate`, Anti-DPI, LEO/NTN Satellite, Custom Camouflage, Dead-Man TTL,
 * Locked-USB Wipe, and Double-Confirmed Panic Wipe Screen (`MIS-01`, `PRT-10`, `THT-26` FIXED!).
 */
@Composable
fun ParanoiaSettingsScreen(
    hud: UiNetworkHud,
    onNetworkConfigChanged: () -> Unit = {},
    onLockVaultNow: () -> Unit,
    onPanicWipeNow: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val lang = LocalShadowLang.current

    var selectedDpi by remember(hud.dpiMode) {
        val raw = hud.dpiMode.trim()
        mutableStateOf(
            if (raw.isBlank() || raw.equals("UNAVAILABLE", ignoreCase = true)) "AmneziaWg" else raw
        )
    }
    var latencyProfile by remember { mutableStateOf("Terrestrial") }
    var selectedCamo by remember { mutableStateOf(AppCamouflageManager.currentMode(context)) }
    var camoWizardTarget by remember { mutableStateOf<CamouflageMode?>(null) }
    var camoPracticeMode by remember { mutableStateOf<CamouflageMode?>(null) }
    var camoStatus by remember { mutableStateOf<String?>(null) }
    var camoIsError by remember { mutableStateOf(false) }
    var usbWipeLocked by remember { mutableStateOf(DeviceSecurityShield.isUsbWipeWhenLockedEnabled(context)) }
    var hardKillOnLock by remember { mutableStateOf(VaultSessionManager.isHardKillOnLockEnabled(context)) }
    var strictTamper by remember { mutableStateOf(DeviceSecurityShield.isStrictTamperEnforcementEnabled(context)) }
    var memlockStatus by remember { mutableStateOf(UiMemlockStatus()) }

    // Multi-replica shadow-box lines: `host:port|public_id_b64|pow_bits` (one per line)
    var boxLines by remember { mutableStateOf("") }
    // Optional 5-hop shadow-mixnode lines: `node_id|host:port|public_id_b64|asn|org|ISO2`
    var mixnodeLines by remember { mutableStateOf("") }
    var delegateAddr by remember { mutableStateOf("") }
    var delegatePubB64 by remember { mutableStateOf("") }
    var defaultPowBits by remember { mutableStateOf("6") }
    var enableDpiWrapper by remember { mutableStateOf(true) }
    var enableBgCover by remember { mutableStateOf(false) }
    var enablePirOmr by remember { mutableStateOf(true) }

    var liveNetStatus by remember { mutableStateOf<String?>(null) }
    var liveNetIsError by remember { mutableStateOf(false) }
    var backupPassphrase by remember { mutableStateOf("") }
    var backupStatus by remember { mutableStateOf<String?>(null) }
    var backupIsError by remember { mutableStateOf(false) }
    var showConfirmPanicDialog by remember { mutableStateOf(false) }
    var consensusAuthVks by remember { mutableStateOf("") }
    var consensusQuorum by remember { mutableStateOf("1") }
    var consensusMixIdx by remember { mutableStateOf("0") }
    var consensusStatus by remember { mutableStateOf<String?>(null) }

    val shdwExportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null && backupPassphrase.length >= 6) {
            val pass = backupPassphrase
            backupPassphrase = ""
            scope.launch {
                val resp = withContext(ShadowDispatchers.NetworkSyncIo) {
                    ShadowCoreBridge.exportBackupShdwStreaming(context, uri, pass)
                }
                if (resp.optString("status") == "ok") {
                    backupIsError = false
                    backupStatus = trEnLang(lang, "✓ Şifreli .shdw yedeği 64 KiB akışla kaydedildi.", "✓ Encrypted .shdw backup streamed (64 KiB).")
                } else {
                    backupIsError = true
                    backupStatus = resp.optString("message", "Export error")
                }
            }
        }
    }

    val shdwImportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null && backupPassphrase.length >= 6) {
            val pass = backupPassphrase
            backupPassphrase = ""
            scope.launch {
                val resp = withContext(ShadowDispatchers.NetworkSyncIo) {
                    ShadowCoreBridge.importBackupShdwStreaming(context, uri, pass)
                }
                if (resp.optString("status") == "ok") {
                    backupIsError = false
                    backupStatus = trEnLang(lang, "✓ Yedek 64 KiB akışla doğrulandı, geri yüklendi ve oturum yenileme kuyruğa alındı!", "✓ Backup streamed, verified, restored & ratchet auto-resync queued!")
                    onNetworkConfigChanged()
                } else {
                    backupIsError = true
                    backupStatus = resp.optString("message", "Import failed")
                }
            }
        }
    }

    val clusterManifestPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        VaultSessionManager.markSystemPickerFinished()
        if (uri != null) {
            scope.launch {
                val parsed = withContext(Dispatchers.IO) {
                    runCatching {
                        val bytes = context.contentResolver.openInputStream(uri)?.use { stream ->
                            val out = ByteArrayOutputStream()
                            val buf = ByteArray(8_192)
                            var total = 0
                            while (true) {
                                val n = stream.read(buf)
                                if (n <= 0) break
                                total += n
                                if (total > 1024 * 1024) throw IllegalArgumentException("Manifest exceeds 1 MiB limit")
                                out.write(buf, 0, n)
                            }
                            out.toByteArray()
                        } ?: ByteArray(0)
                        JSONObject(String(bytes, Charsets.UTF_8))
                    }
                }
                parsed.onSuccess { json ->
                    val bLines = json.optString("box_lines").ifBlank {
                        val arr = json.optJSONArray("boxes")
                        buildList {
                            if (arr != null) {
                                for (i in 0 until arr.length()) {
                                    val o = arr.optJSONObject(i) ?: continue
                                    add("${o.optString("addr")}|${o.optString("pub")}|${o.optInt("pow_bits", 4)}")
                                }
                            }
                        }.joinToString("\n")
                    }
                    val mLines = json.optString("mixnode_lines").ifBlank {
                        val arr = json.optJSONArray("mixnodes")
                        buildList {
                            if (arr != null) {
                                for (i in 0 until arr.length()) {
                                    val o = arr.optJSONObject(i) ?: continue
                                    add("${o.optString("id")}|${o.optString("addr")}|${o.optString("pub")}|${o.optInt("asn", 64512)}|${o.optString("org")}|${o.optString("iso")}")
                                }
                            }
                        }.joinToString("\n")
                    }
                    val delObj = json.optJSONObject("delegate")
                    if (bLines.isNotBlank()) boxLines = bLines
                    if (json.has("mixnode_lines") || mLines.isNotBlank()) mixnodeLines = mLines
                    if (delObj != null) {
                        delegateAddr = delObj.optString("addr", delegateAddr)
                        delegatePubB64 = delObj.optString("pub", delegatePubB64)
                    }
                    if (json.has("pow_bits")) defaultPowBits = json.optInt("pow_bits", 4).toString()
                    if (json.has("dpi_mode")) {
                        val rawDpi = json.optString("dpi_mode", selectedDpi).trim()
                        if (rawDpi.equals("none", ignoreCase = true) ||
                            rawDpi.equals("off", ignoreCase = true) ||
                            rawDpi.equals("disabled", ignoreCase = true)
                        ) {
                            selectedDpi = "None"
                            enableDpiWrapper = false
                        } else if (rawDpi.isNotBlank()) {
                            selectedDpi = rawDpi
                            enableDpiWrapper = true
                        }
                    }
                    if (json.has("enable_dpi_wrapper")) {
                        enableDpiWrapper = json.optBoolean("enable_dpi_wrapper", enableDpiWrapper)
                    }
                    if (json.has("enable_background_cover")) {
                        enableBgCover = json.optBoolean("enable_background_cover", enableBgCover)
                    }
                    if (json.has("enable_pir_omr")) {
                        enablePirOmr = json.optBoolean("enable_pir_omr", enablePirOmr)
                    }
                    liveNetIsError = false
                    liveNetStatus = trEnLang(
                        lang,
                        trEnNow("Küme manifesti yüklendi — Canlı Ağa Bağlan'a dokunun.", "Cluster manifest loaded — tap Connect Live Network."),
                        "Cluster manifest loaded — tap Connect Live Network."
                    )
                }.onFailure { ex ->
                    liveNetIsError = true
                    liveNetStatus = ex.message ?: "Manifest parse error"
                }
            }
        }
    }

    LaunchedEffect(Unit) {
        memlockStatus = withContext(ShadowDispatchers.CryptoIo) {
            ShadowCoreBridge.getMemlockStatus()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = trEn("MAX-PARANOIA Ağ, 5-Hop Mixnet, Kamuflaj & Adli Güvenlik", "MAX-PARANOIA Network, 5-Hop Mixnet, Camouflage & Forensics"),
            color = ShadowColors.QuantumCyan,
            fontWeight = FontWeight.Bold,
            fontSize = 16.sp
        )

        // Honest Live Telemetry Card (`THT-11` FIXED: displays real_mixnet_hops!)
        Card(colors = CardDefaults.cardColors(containerColor = ShadowColors.SurfaceCard)) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = "${hud.backend} · ${trEn("Gerçek Mixnet Atlama", "Real Mixnet Hops")}: ${hud.realMixnetHops} · ${trEn("Düzlem", "Planes")}: ${hud.activePlanes}",
                    color = if (hud.nativeConnected) ShadowColors.VerifiedEmerald else ShadowColors.PanicCrimson,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp
                )
                hud.activeHops.forEachIndexed { idx, hop ->
                    Text("Hop ${idx + 1}: $hop", color = ShadowColors.TextPrimary, fontSize = 11.sp)
                }
                Text(
                    text = "DPI: ${hud.dpiMode} · Delegate: ${if (hud.delegateActive) "ON" else "OFF"} · PIR/OMR: ${if (hud.pirOmrEnabled) "ON" else "OFF"} · RTT: ~${hud.estimatedRttMs} ms · mlockall: ${if (memlockStatus.mlockallLocked) "LOCKED" else "BEST-EFFORT"} · dumpable=0: ${memlockStatus.dumpableDisabled}",
                    color = ShadowColors.TextMuted,
                    fontSize = 10.sp
                )
                val adaptiveBudget = remember(context) {
                    org.shadow.app.service.AdaptiveTrafficPolicy.evaluate(context, lockedSpooler = false)
                }
                val tierLabel = when (adaptiveBudget.tier) {
                    org.shadow.app.service.TrafficBudgetTier.WIFI_OR_CHARGING -> trEn("Wi-Fi / Şarjda", "Wi-Fi / Charging")
                    org.shadow.app.service.TrafficBudgetTier.BATTERY_CELLULAR -> trEn("Pil + Hücresel", "Battery + Cellular")
                    org.shadow.app.service.TrafficBudgetTier.POWER_SAVER_OR_LOCKED -> trEn("Pil Tasarrufu / Kilitli", "Power Saver / Locked")
                }
                Text(
                    text = trEn(
                        "Uyarlanabilir Pil Bütçesi ($tierLabel): Cover ${adaptiveBudget.coverIntervalSecs} sn · Poll ${adaptiveBudget.pollIntervalMs / 1000.0} sn · ~${adaptiveBudget.estimatedMbPerHour} MB/saat",
                        "Adaptive Battery Budget ($tierLabel): Cover ${adaptiveBudget.coverIntervalSecs}s · Poll ${adaptiveBudget.pollIntervalMs / 1000.0}s · ~${adaptiveBudget.estimatedMbPerHour} MB/h"
                    ),
                    color = ShadowColors.QuantumCyan,
                    fontSize = 10.sp
                )
            }
        }

        // Anti-DPI & LEO/NTN Satellite Profile Selector
        Card(colors = CardDefaults.cardColors(containerColor = ShadowColors.SurfaceCard)) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(trEn("Anti-DPI & Uydu (LEO/NTN) Profili", "Anti-DPI & Satellite (LEO/NTN) Profile"), color = ShadowColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    listOf(
                        "AmneziaWg" to "amnezia",
                        "QuicMasque" to "quic",
                        "WebTunnel" to "webtunnel",
                        "XtlsReality" to "reality",
                        "Snowflake" to "snowflake",
                    ).forEach { (label, wire) ->
                        FilterChip(
                            selected = selectedDpi.contains(label, ignoreCase = true),
                            onClick = {
                                selectedDpi = label
                                scope.launch {
                                    withContext(ShadowDispatchers.CryptoIo) {
                                        ShadowCoreBridge.setDpiObfuscationMode(wire)
                                    }
                                    onNetworkConfigChanged()
                                }
                            },
                            label = { Text(label, fontSize = 10.sp) }
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = latencyProfile == "Terrestrial",
                        onClick = { latencyProfile = "Terrestrial" },
                        label = { Text(trEn("Karasal (Wi-Fi/5G)", "Terrestrial (Wi-Fi/5G)"), fontSize = 11.sp) }
                    )
                    FilterChip(
                        selected = latencyProfile == "HighLatencyLeoNtn",
                        onClick = { latencyProfile = "HighLatencyLeoNtn" },
                        label = { Text(trEn("LEO/NTN Uydu (45s)", "LEO/NTN Satellite (45s)"), fontSize = 11.sp) }
                    )
                }
            }
        }

        // Multi-Replica shadow-box + 5-Hop shadow-mixnode + shadow-delegate Configurator (`MIS-01`, `PRT-10`)
        Card(colors = CardDefaults.cardColors(containerColor = ShadowColors.SurfaceCard)) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    trEn("Canlı Küme Bağlantısı (Multi-Box + 5-Hop Mixnodes + Delegate)", "Live Cluster Config (Multi-Box + 5-Hop Mixnodes + Delegate)"),
                    color = ShadowColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp
                )
                OutlinedButton(
                    onClick = {
                        VaultSessionManager.markSystemPickerLaunched()
                        clusterManifestPicker.launch(arrayOf("application/json", "text/*", "*/*"))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text(trEn("Küme Dosyasından Yükle (.json)", "Import Cluster Manifest (.json)"), fontSize = 12.sp) }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    FilterChip(selected = enableDpiWrapper, onClick = { enableDpiWrapper = !enableDpiWrapper }, label = { Text("DPI Wrap", fontSize = 11.sp) })
                    FilterChip(selected = enableBgCover, onClick = { enableBgCover = !enableBgCover }, label = { Text("Poisson Cover", fontSize = 11.sp) })
                    FilterChip(selected = enablePirOmr, onClick = { enablePirOmr = !enablePirOmr }, label = { Text("PIR/OMR", fontSize = 11.sp) })
                }
                Button(
                    onClick = {
                        scope.launch {
                            val fallbackPow = defaultPowBits.toIntOrNull()?.coerceIn(0, 20) ?: 6
                            val parsedBoxes = boxLines.lines().mapNotNull { line ->
                                val p = line.trim().split("|")
                                if (p.size >= 2 && p[0].isNotBlank() && p[1].length >= 20) {
                                    LiveBoxEndpointConfig(
                                        addr = p[0].trim(),
                                        publicIdentityB64 = p[1].trim(),
                                        powBits = p.getOrNull(2)?.trim()?.toIntOrNull() ?: fallbackPow,
                                    )
                                } else null
                            }
                            val parsedMix = mixnodeLines.lines().mapNotNull { line ->
                                val p = line.trim().split("|")
                                if (p.size >= 6 && p[1].isNotBlank() && p[2].length >= 20) {
                                    LiveMixNodeEndpointConfig(
                                        nodeId = p[0].trim(),
                                        addr = p[1].trim(),
                                        publicIdentityB64 = p[2].trim(),
                                        asn = p[3].trim().toIntOrNull() ?: 64512,
                                        hostingOrg = p[4].trim(),
                                        jurisdictionIso2 = p[5].trim(),
                                    )
                                } else null
                            }
                            if (parsedBoxes.isEmpty()) {
                                liveNetIsError = true
                                liveNetStatus = trEnLang(
                                    lang,
                                    trEnNow("En az 1 geçerli 'host:port|PUB_B64' shadow-box satırı girin.", "Enter at least 1 valid 'host:port|PUB_B64' shadow-box line."),
                                    "Enter at least 1 valid 'host:port|PUB_B64' shadow-box line."
                                )
                                return@launch
                            }
                            val resp = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.configureLiveNetworkFull(
                                    boxReplicas = parsedBoxes,
                                    mixnodes = parsedMix,
                                    delegateAddr = delegateAddr.takeIf { it.isNotBlank() },
                                    delegatePubB64 = delegatePubB64.takeIf { it.isNotBlank() },
                                    dpiMode = selectedDpi,
                                    latencyProfile = latencyProfile,
                                    enableDpiWrapper = enableDpiWrapper,
                                    enableBackgroundCover = enableBgCover,
                                    enablePirOmr = enablePirOmr,
                                )
                            }
                            if (resp.optString("status") == "ok") {
                                liveNetIsError = false
                                onNetworkConfigChanged()
                                liveNetStatus = trEnLang(
                                    lang,
                                    trEnNow("Canlı ağ etkin: ${parsedMix.size}-hop mixnet + ${parsedBoxes.size} box replica!", "Live network active: ${parsedMix.size}-hop mixnet + ${parsedBoxes.size} box replicas!"),
                                    "Live network active: ${parsedMix.size}-hop mixnet + ${parsedBoxes.size} box replicas!"
                                )
                            } else {
                                liveNetIsError = true
                                liveNetStatus = resp.optString("message", "Live network error")
                            }
                        }
                    },
                    enabled = boxLines.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) { Text(trEn("Canlı Ağa Bağlan (PQ-Noise + $selectedDpi)", "Connect Live Network (PQ-Noise + $selectedDpi)")) }
                liveNetStatus?.let {
                    Text(
                        text = it,
                        color = if (liveNetIsError) ShadowColors.PanicCrimson else ShadowColors.VerifiedEmerald,
                        fontSize = 11.sp
                    )
                }
                OutlinedTextField(
                    value = boxLines,
                    onValueChange = { boxLines = it },
                    label = { Text(trEnNow("shadow-box (host:port|PUB_B64|pow — satır başına 1)", "shadow-box (host:port|PUB_B64|pow — 1 per line)")) },
                    minLines = 1,
                    maxLines = 2,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = mixnodeLines,
                    onValueChange = { mixnodeLines = it },
                    label = { Text("5-Hop shadow-mixnode (id|host:port|PUB_B64|asn|org|ISO2)") },
                    minLines = 1,
                    maxLines = 2,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = delegateAddr,
                        onValueChange = { delegateAddr = it },
                        label = { Text("Delegate host:port") },
                        singleLine = true,
                        modifier = Modifier.weight(1.2f)
                    )
                    OutlinedTextField(
                        value = defaultPowBits,
                        onValueChange = { defaultPowBits = it.filter(Char::isDigit).take(2) },
                        label = { Text("PoW bits") },
                        singleLine = true,
                        modifier = Modifier.weight(0.6f)
                    )
                }
                OutlinedTextField(
                    value = delegatePubB64,
                    onValueChange = { delegatePubB64 = it },
                    label = { Text("SHADOW_DELEGATE_PUBLIC_ID (Base64)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        // Live Consensus Directory Fetch & m-of-n Threshold Verification (`MIS-02`)
        Card(colors = CardDefaults.cardColors(containerColor = ShadowColors.SurfaceCard)) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    trEn("Canlı Konsensüs Dizini Çek & Doğrula (m-of-n PQ)", "Fetch & Verify Live Consensus Directory (m-of-n PQ)"),
                    color = ShadowColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp,
                )
                OutlinedTextField(
                    value = consensusAuthVks,
                    onValueChange = { consensusAuthVks = it },
                    label = { Text(trEn("Otorite DualVerifyingKey Base64 (satır başına 1)", "Authority DualVerifyingKey Base64 (1 per line)")) },
                    minLines = 1,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = consensusQuorum,
                        onValueChange = { consensusQuorum = it.filter(Char::isDigit).take(2) },
                        label = { Text("Quorum m") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedTextField(
                        value = consensusMixIdx,
                        onValueChange = { consensusMixIdx = it.filter(Char::isDigit).take(2) },
                        label = { Text("Mixnode #") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                }
                OutlinedButton(
                    enabled = consensusAuthVks.isNotBlank(),
                    onClick = {
                        ShadowDebugTrace.ui("ParanoiaSettingsScreen", "fetch_consensus_directory")
                        scope.launch {
                            val auths = consensusAuthVks.lines().map { it.trim() }.filter { it.isNotEmpty() }
                            val q = consensusQuorum.toIntOrNull()?.coerceAtLeast(1) ?: 1
                            val idx = consensusMixIdx.toIntOrNull()?.coerceAtLeast(0) ?: 0
                            val r = withContext(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.fetchAndVerifyConsensusDirectory(auths, q, idx)
                            }
                            consensusStatus = if (r.optString("status") == "ok") {
                                onNetworkConfigChanged()
                                val ep = r.optJSONObject("data")?.optLong("verified_epoch", 0L) ?: 0L
                                trEnLang(lang, "✓ Konsensüs Dizini doğrulandı (Epoch #$ep) ve mixnode'lar yenilendi!", "✓ Consensus Directory verified (Epoch #$ep) and mixnodes hot-reloaded!")
                            } else {
                                r.optString("message", "Directory verify failed")
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(trEn("Dizini Çek & Doğrula", "Fetch & Verify Directory"), fontSize = 12.sp) }
                consensusStatus?.let {
                    Text(it, color = ShadowColors.QuantumCyan, fontSize = 11.sp)
                }
            }
        }

        // Custom Camouflage Triggers (3-Step Verified Interactive Wizard) + Locked-USB Forensic Wipe (`PRT-18`, `VLN-72`)
        Card(colors = CardDefaults.cardColors(containerColor = ShadowColors.SurfaceCard)) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(trEn("Uygulama Kamuflajı & 3× Doğrulamalı Anahtar", "App Camouflage & 3× Verified Key Setup"), color = ShadowColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text(
                    trEn(
                        "Hesap Makinesi veya Notlar seçildiğinde önce 3 aşamalı etkileşimli anahtar kurulumu açılır; doğrulama tamamlanmadan kamuflaj etkinleşmez.",
                        "Choosing Calculator or Notes launches the 3-step interactive key enrollment wizard so you can never lock yourself out.",
                    ),
                    color = ShadowColors.TextMuted,
                    fontSize = 11.sp,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    CamouflageMode.entries.forEach { mode ->
                        FilterChip(
                            selected = selectedCamo == mode,
                            onClick = {
                                if (mode == CamouflageMode.SHADOW) {
                                    selectedCamo = CamouflageMode.SHADOW
                                    AppCamouflageManager.applyCamouflage(context, CamouflageMode.SHADOW)
                                    scope.launch {
                                        withContext(ShadowDispatchers.CryptoIo) {
                                            ShadowCoreBridge.updateSelfProfile(camouflageMode = CamouflageMode.SHADOW.name)
                                        }
                                        onNetworkConfigChanged()
                                    }
                                    camoIsError = false
                                    camoStatus = trEnLang(lang, "✓ ${StealthStorageConfig.brandName()} normal görünümüne dönüldü.", "✓ Restored normal ${StealthStorageConfig.brandName()} launcher appearance.")
                                } else {
                                    camoWizardTarget = mode
                                }
                            },
                            label = { Text(mode.label, fontSize = 11.sp) }
                        )
                    }
                }
                if (selectedCamo != CamouflageMode.SHADOW) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = { camoWizardTarget = selectedCamo },
                            modifier = Modifier.weight(1f),
                        ) { Text(trEn("Anahtarı Değiştir (3×)", "Change Key (3×)"), fontSize = 11.sp) }
                        OutlinedButton(
                            onClick = { camoPracticeMode = selectedCamo },
                            modifier = Modifier.weight(1f),
                        ) { Text(trEn("Canlı Test Et", "Practice Unlock"), fontSize = 11.sp) }
                    }
                }
                camoStatus?.let {
                    Text(it, color = if (camoIsError) ShadowColors.PanicCrimson else ShadowColors.VerifiedEmerald, fontSize = 11.sp)
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        trEn("Kilitliyken USB Veri Kablosunda Otomatik İmha", "Auto Panic Wipe on Locked USB Data Attach"),
                        color = ShadowColors.TextPrimary,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f),
                    )
                    Switch(
                        checked = usbWipeLocked,
                        onCheckedChange = { enabled ->
                            usbWipeLocked = enabled
                            DeviceSecurityShield.setUsbWipeWhenLockedEnabled(context, enabled)
                            scope.launch(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.setUsbWipeWhenLocked(enabled)
                            }
                        }
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        trEn("Kilitte Süreç Öldür (ART Heap Sıfır-Kalıntı)", "Hard-Kill Lock (ART Heap Zero-Residue)"),
                        color = ShadowColors.TextPrimary,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f),
                    )
                    Switch(
                        checked = hardKillOnLock,
                        onCheckedChange = { enabled ->
                            hardKillOnLock = enabled
                            VaultSessionManager.setHardKillOnLockEnabled(context, enabled)
                        }
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        trEn("Sürekli Müdahale Koruması (15sn Hard-Kill)", "Strict Continuous Tamper Hard-Kill (15s)"),
                        color = ShadowColors.TextPrimary,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f),
                    )
                    Switch(
                        checked = strictTamper,
                        onCheckedChange = { enabled ->
                            strictTamper = enabled
                            DeviceSecurityShield.setStrictTamperEnforcementEnabled(context, enabled)
                        }
                    )
                }
            }
        }

        // Streaming `.shdw` Export/Import + Lock + Double-Confirmed Panic Wipe (`THT-26`)
        Card(colors = CardDefaults.cardColors(containerColor = ShadowColors.SurfaceCard)) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(trEn("Şifreli Yedek (.shdw v2) & Acil İmha", "Encrypted Backup (.shdw v2) & Emergency Wipe"), color = ShadowColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                OutlinedTextField(
                    value = backupPassphrase,
                    onValueChange = { backupPassphrase = it },
                    label = { Text(trEn("Yedek Parolası (Argon2id + 3×256b)", "Backup Passphrase (Argon2id + 3×256b)")) },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            shdwExportLauncher.launch(if (StealthStorageConfig.isChameleonBuild) "vault-backup.bin" else "piristu-backup.shdw")
                        },
                        enabled = backupPassphrase.length >= 6,
                        modifier = Modifier.weight(1f)
                    ) { Text(trEn("Dışa Aktar", "Export"), fontSize = 11.sp) }

                    OutlinedButton(
                        onClick = {
                            VaultSessionManager.markSystemPickerLaunched()
                            shdwImportLauncher.launch(arrayOf("*/*"))
                        },
                        enabled = backupPassphrase.length >= 6,
                        modifier = Modifier.weight(1f)
                    ) { Text(trEn("Geri Yükle", "Restore"), fontSize = 11.sp) }
                }
                backupStatus?.let {
                    Text(it, color = if (backupIsError) ShadowColors.PanicCrimson else ShadowColors.VerifiedEmerald, fontSize = 11.sp)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onLockVaultNow, modifier = Modifier.weight(1f)) {
                        Text(trEn("Kilitle & RAM Sıfırla", "Lock & Zeroize RAM"))
                    }
                    Button(
                        onClick = { showConfirmPanicDialog = true },
                        colors = ButtonDefaults.buttonColors(containerColor = ShadowColors.PanicCrimson),
                        modifier = Modifier.weight(1f)
                    ) { Text(trEn("StrongBox+Disk İmha", "StrongBox+Disk Wipe")) }
                }
            }
        }
    }

    camoWizardTarget?.let { target ->
        CamouflageSetupWizardDialog(
            targetMode = target,
            onDismiss = { camoWizardTarget = null },
            onCompleteCalculator = { calcSeq, lockNow ->
                camoWizardTarget = null
                selectedCamo = CamouflageMode.CALCULATOR
                AppCamouflageManager.saveCalcTrigger(context, calcSeq)
                val existingNotes = AppCamouflageManager.getNotesTrigger(context)
                scope.launch {
                    val r = withContext(ShadowDispatchers.CryptoIo) {
                        val trig = ShadowCoreBridge.setCamouflageTriggers(calcSeq, existingNotes)
                        ShadowCoreBridge.updateSelfProfile(camouflageMode = CamouflageMode.CALCULATOR.name)
                        trig
                    }
                    AppCamouflageManager.applyCamouflage(context, CamouflageMode.CALCULATOR)
                    camoIsError = r.optString("status") != "ok"
                    camoStatus = if (!camoIsError) {
                        trEnLang(lang, "✓ Hesap Makinesi kamuflajı 3× doğrulama ile etkinleştirildi.", "✓ Calculator camouflage enabled after 3× verification.")
                    } else {
                        r.optString("message", "Error")
                    }
                    if (!camoIsError && lockNow) {
                        onLockVaultNow()
                    } else {
                        onNetworkConfigChanged()
                    }
                }
            },
            onCompleteNotes = { notesKey, lockNow ->
                camoWizardTarget = null
                selectedCamo = CamouflageMode.NOTES
                AppCamouflageManager.saveNotesTrigger(context, notesKey.title, notesKey.body)
                val encodedNotes = AppCamouflageManager.encodeNotesKey(notesKey.title, notesKey.body)
                val existingCalc = AppCamouflageManager.getCalcTrigger(context)
                scope.launch {
                    val r = withContext(ShadowDispatchers.CryptoIo) {
                        val trig = ShadowCoreBridge.setCamouflageTriggers(existingCalc, encodedNotes)
                        ShadowCoreBridge.updateSelfProfile(camouflageMode = CamouflageMode.NOTES.name)
                        trig
                    }
                    AppCamouflageManager.applyCamouflage(context, CamouflageMode.NOTES)
                    camoIsError = r.optString("status") != "ok"
                    camoStatus = if (!camoIsError) {
                        trEnLang(lang, "✓ Not Defteri kamuflajı (Başlık + İçerik) 3× doğrulama ile etkinleştirildi.", "✓ Notes camouflage (Title + Content) enabled after 3× verification.")
                    } else {
                        r.optString("message", "Error")
                    }
                    if (!camoIsError && lockNow) {
                        onLockVaultNow()
                    } else {
                        onNetworkConfigChanged()
                    }
                }
            },
        )
    }

    camoPracticeMode?.let { pMode ->
        CamouflagePracticeDialog(
            mode = pMode,
            onDismiss = { camoPracticeMode = null },
            onSuccess = {
                camoPracticeMode = null
                camoIsError = false
                camoStatus = trEnLang(
                    lang,
                    "✓ Test başarılı! Gerçek kilit ekranında aynı girişle ${StealthStorageConfig.brandName()} açılacaktır.",
                    "✓ Practice passed! The same input will unlock ${StealthStorageConfig.brandName()} from the real decoy screen.",
                )
            },
        )
    }

    // THT-26 FIX: Mandatory double-confirmation before irreversible Panic Wipe!
    if (showConfirmPanicDialog) {
        AlertDialog(
            onDismissRequest = { showConfirmPanicDialog = false },
            title = { Text(trEn("Kalıcı StrongBox + Disk İmhası?", "Irreversible StrongBox + Disk Wipe?"), fontWeight = FontWeight.Bold) },
            text = {
                    Text(
                        trEn(
                            "Bu işlem Android StrongBox donanım anahtarını ve tüm yerel kasayı geri dönülemez şekilde imha eder.",
                            "This permanently destroys the Android StrongBox hardware key and shreds the entire local vault."
                        )
                    )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showConfirmPanicDialog = false
                        onPanicWipeNow()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = ShadowColors.PanicCrimson),
                ) { Text(trEn("Evet, Kalıcı İmha Et", "Yes, Permanently Wipe")) }
            },
            dismissButton = {
                TextButton(onClick = { showConfirmPanicDialog = false }) { Text(trEn("Vazgeç", "Cancel")) }
            },
        )
    }
}
