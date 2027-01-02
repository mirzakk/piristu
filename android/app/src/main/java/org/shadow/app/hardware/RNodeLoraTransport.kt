package org.shadow.app.hardware

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import android.util.Base64
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.runBestEffort
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.VaultSessionManager
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Real Android RNode / SX1262 LoRa KISS TNC Driver (`RNodeLoraTransport` — Phase 4.4 `Y8` Hardened).
 *
 * 1. **Real Android `UsbManager` USB-OTG Serial Driver (115200 8N1):**
 *    Supports CDC-ACM (ESP32-S3 RNode), Silicon Labs CP210x (Heltec / LilyGO TTGO LoRa32),
 *    WCH CH340/CH9102, and FTDI with vendor-specific `controlTransfer` line coding,
 *    RNode KISS radio configuration (`CMD_FREQUENCY`, `CMD_BANDWIDTH`, `CMD_TXPOWER`, `CMD_SF`,
 *    `CMD_CR`, `CMD_RADIO_STATE`), and real `bulkTransfer` KISS TX/RX!
 * 2. **Strict BadUSB / `K4` Guard:**
 *    NEVER opens USB-OTG while vault is locked, and ALWAYS rejects composite devices exposing
 *    HID keyboard/mouse, ADB, Mass-Storage, or RNDIS interfaces!
 * 3. **Direct Chat Queue <-> LoRa Pipeline:**
 *    `sendQueuedMessagesOverLora` & `startLoraInboundListener` bridge `ShadowCoreBridge.exportDtnMeshBundle`
 *    -> `loraEncodeKissFrames` -> USB-OTG / TCP-KISS RNode -> `loraDecodeKissFrames` -> `ingestDtnMeshBundle`!
 */
object RNodeLoraTransport {
    const val ACTION_USB_RNODE_PERMISSION = "com.localtools.core.ACTION_USB_SERIAL_PERMISSION"

    private const val VID_CP210X = 0x10C4
    private const val VID_CH340 = 0x1A86
    private const val VID_FTDI = 0x0403
    private const val VID_ESP32_CDC = 0x303A
    private const val VID_ADAFRUIT = 0x239A

    private val KNOWN_RNODE_USB_VIDS = setOf(
        VID_CP210X,
        VID_CH340,
        VID_FTDI,
        VID_ESP32_CDC,
        VID_ADAFRUIT,
    )

    // Standard RNode KISS protocol framing & radio setup commands
    private const val KISS_FEND: Byte = 0xC0.toByte()
    private const val KISS_FESC: Byte = 0xDB.toByte()
    private const val KISS_TFEND: Byte = 0xDC.toByte()
    private const val KISS_TFESC: Byte = 0xDD.toByte()
    private const val CMD_FREQUENCY: Byte = 0x01
    private const val CMD_BANDWIDTH: Byte = 0x02
    private const val CMD_TXPOWER: Byte = 0x03
    private const val CMD_SF: Byte = 0x04
    private const val CMD_CR: Byte = 0x05
    private const val CMD_RADIO_STATE: Byte = 0x06
    private const val RADIO_STATE_ON: Byte = 0x01

    private val listenerRunning = AtomicBoolean(false)
    private var inboundJob: Job? = null
    private val loraTxCount = AtomicInteger(0)
    private val loraRxCount = AtomicInteger(0)

    fun isInboundListenerRunning(): Boolean = listenerRunning.get()
    fun txFrameCount(): Int = loraTxCount.get()
    fun rxFrameCount(): Int = loraRxCount.get()

    /** Reject any composite USB device advertising HID, Mass-Storage, ADB, or RNDIS (`K4` BadUSB defense). */
    internal fun isSafePureSerialRNode(dev: UsbDevice): Boolean {
        if (dev.vendorId !in KNOWN_RNODE_USB_VIDS) return false
        var hasBulkSerial = false
        for (i in 0 until dev.interfaceCount) {
            val iface = dev.getInterface(i)
            val cls = iface.interfaceClass
            // Hostile composite classes MUST immediately disqualify the device!
            if (cls == UsbConstants.USB_CLASS_HID ||
                cls == UsbConstants.USB_CLASS_MASS_STORAGE ||
                cls == UsbConstants.USB_CLASS_WIRELESS_CONTROLLER ||
                (cls == UsbConstants.USB_CLASS_VENDOR_SPEC && iface.interfaceSubclass == 0x42 && iface.interfaceProtocol == 0x01) // ADB
            ) {
                return false
            }
            if (cls == UsbConstants.USB_CLASS_CDC_DATA ||
                cls == UsbConstants.USB_CLASS_COMM ||
                cls == UsbConstants.USB_CLASS_VENDOR_SPEC
            ) {
                hasBulkSerial = true
            }
        }
        return hasBulkSerial
    }

    fun findAttachedUsbRNode(context: Context): UsbDevice? {
        if (!VaultSessionManager.isUnlocked()) return null
        val mgr = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return null
        return mgr.deviceList.values.firstOrNull { isSafePureSerialRNode(it) }
    }

    fun listAttachedUsbRNodeDevices(context: Context): List<String> {
        val mgr = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return emptyList()
        return mgr.deviceList.values
            .filter { isSafePureSerialRNode(it) }
            .map { dev ->
                val perm = if (mgr.hasPermission(dev)) "izinli" else "izin-gerekli"
                "${dev.productName ?: "RNode"} (VID=0x${dev.vendorId.toString(16)}, PID=0x${dev.productId.toString(16)}, $perm)"
            }
    }

    fun requestUsbPermissionIfNeeded(context: Context, device: UsbDevice): Boolean {
        if (!VaultSessionManager.isUnlocked() || !isSafePureSerialRNode(device)) return false
        val mgr = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return false
        if (mgr.hasPermission(device)) return true
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getBroadcast(
            context,
            0,
            Intent(ACTION_USB_RNODE_PERMISSION).setPackage(context.packageName),
            flags,
        )
        mgr.requestPermission(device, pi)
        return false
    }

    /** Build RNode KISS configuration packet stream (frequency, bandwidth, SF, CR, TX power, radio ON). */
    internal fun buildRNodeConfigKiss(
        freqHz: Long = 868_100_000L,
        bandwidthHz: Int = 125_000,
        spreadingFactor: Int = 8,
        codingRate: Int = 5,
        txPowerDbm: Int = 14,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        fun emitCmd(cmd: Byte, data: ByteArray) {
            out.write(KISS_FEND.toInt())
            out.write(cmd.toInt())
            for (b in data) {
                when (b) {
                    KISS_FEND -> {
                        out.write(KISS_FESC.toInt())
                        out.write(KISS_TFEND.toInt())
                    }
                    KISS_FESC -> {
                        out.write(KISS_FESC.toInt())
                        out.write(KISS_TFESC.toInt())
                    }
                    else -> out.write(b.toInt() and 0xFF)
                }
            }
            out.write(KISS_FEND.toInt())
        }
        emitCmd(
            CMD_FREQUENCY,
            byteArrayOf(
                ((freqHz ushr 24) and 0xFF).toByte(),
                ((freqHz ushr 16) and 0xFF).toByte(),
                ((freqHz ushr 8) and 0xFF).toByte(),
                (freqHz and 0xFF).toByte(),
            )
        )
        emitCmd(
            CMD_BANDWIDTH,
            byteArrayOf(
                ((bandwidthHz ushr 24) and 0xFF).toByte(),
                ((bandwidthHz ushr 16) and 0xFF).toByte(),
                ((bandwidthHz ushr 8) and 0xFF).toByte(),
                (bandwidthHz and 0xFF).toByte(),
            )
        )
        emitCmd(CMD_TXPOWER, byteArrayOf(txPowerDbm.coerceIn(0, 22).toByte()))
        emitCmd(CMD_SF, byteArrayOf(spreadingFactor.coerceIn(7, 12).toByte()))
        emitCmd(CMD_CR, byteArrayOf(codingRate.coerceIn(5, 8).toByte()))
        emitCmd(CMD_RADIO_STATE, byteArrayOf(RADIO_STATE_ON))
        return out.toByteArray()
    }

    private data class OpenUsbSerial(
        val conn: UsbDeviceConnection,
        val iface: UsbInterface,
        val epIn: UsbEndpoint,
        val epOut: UsbEndpoint,
    ) : AutoCloseable {
        override fun close() {
            runBestEffort("rnode_release_iface") { conn.releaseInterface(iface) }
            runBestEffort("rnode_close_conn") { conn.close() }
        }
    }

    private fun openUsbOtgSerial115200(context: Context, device: UsbDevice): OpenUsbSerial? {
        if (!VaultSessionManager.isUnlocked() || !isSafePureSerialRNode(device)) return null
        val mgr = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return null
        if (!mgr.hasPermission(device)) return null

        var targetIface: UsbInterface? = null
        var epIn: UsbEndpoint? = null
        var epOut: UsbEndpoint? = null
        for (i in 0 until device.interfaceCount) {
            val iface = device.getInterface(i)
            var foundIn: UsbEndpoint? = null
            var foundOut: UsbEndpoint? = null
            for (e in 0 until iface.endpointCount) {
                val ep = iface.getEndpoint(e)
                if (ep.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    if (ep.direction == UsbConstants.USB_DIR_IN) foundIn = ep
                    if (ep.direction == UsbConstants.USB_DIR_OUT) foundOut = ep
                }
            }
            if (foundIn != null && foundOut != null) {
                targetIface = iface
                epIn = foundIn
                epOut = foundOut
                break
            }
        }
        val iface = targetIface ?: return null
        val inEp = epIn ?: return null
        val outEp = epOut ?: return null
        val conn = mgr.openDevice(device) ?: return null
        if (!conn.claimInterface(iface, true)) {
            conn.close()
            return null
        }

        // Configure 115200 8N1 line coding according to USB-UART bridge chipset
        when (device.vendorId) {
            VID_CP210X -> {
                // Silicon Labs CP210x: IFC_ENABLE (0x00=1), SET_BAUDRATE (0x1E), SET_LINE_CTL (0x03=8N1)
                conn.controlTransfer(0x41, 0x00, 0x0001, 0, null, 0, 1000)
                val baud = byteArrayOf(0x00, 0xC2.toByte(), 0x01, 0x00) // 115200 LE
                conn.controlTransfer(0x41, 0x1E, 0, 0, baud, baud.size, 1000)
                conn.controlTransfer(0x41, 0x03, 0x0800, 0, null, 0, 1000)
            }
            VID_CH340 -> {
                // WCH CH340/CH9102: SERIAL_INIT + 115200 baud divisor + 8N1 LCR
                conn.controlTransfer(0x40, 0xA1, 0, 0, null, 0, 1000)
                conn.controlTransfer(0x40, 0x9A, 0x1312, 0xCC03, null, 0, 1000)
                conn.controlTransfer(0x40, 0x9A, 0x0F2C, 0x0008, null, 0, 1000)
                conn.controlTransfer(0x40, 0x9A, 0x2518, 0x00C3, null, 0, 1000)
            }
            VID_FTDI -> {
                // FTDI: RESET, SET_BAUDRATE (115200 -> divisor 0x001A), SET_DATA (8N1 = 0x0008)
                conn.controlTransfer(0x40, 0x00, 0x0000, 0, null, 0, 1000)
                conn.controlTransfer(0x40, 0x03, 0x001A, 0, null, 0, 1000)
                conn.controlTransfer(0x40, 0x04, 0x0008, 0, null, 0, 1000)
            }
            else -> {
                // Standard USB CDC-ACM (ESP32-S3 / Adafruit Feather): SET_LINE_CODING (0x20) + DTR/RTS (0x22)
                val lineCoding = byteArrayOf(0x00, 0xC2.toByte(), 0x01, 0x00, 0x00, 0x00, 0x08)
                conn.controlTransfer(0x21, 0x20, 0, 0, lineCoding, lineCoding.size, 1000)
                conn.controlTransfer(0x21, 0x22, 0x0003, 0, null, 0, 1000)
            }
        }
        return OpenUsbSerial(conn, iface, inEp, outEp)
    }

    /** Transmit KISS bytes over a live USB-OTG RNode serial device (configuring LoRa RF parameters first). */
    fun transmitKissOverUsbOtg(
        context: Context,
        kissBytes: ByteArray,
        freqHz: Long = 868_100_000L,
        bandwidthHz: Int = 125_000,
        spreadingFactor: Int = 8,
        txPowerDbm: Int = 14,
    ): Result<Int> = runCatching {
        val dev = findAttachedUsbRNode(context) ?: error("No safe USB-OTG RNode attached")
        if (!requestUsbPermissionIfNeeded(context, dev)) {
            error("USB-OTG permission requested; approve prompt and retry")
        }
        val serial = openUsbOtgSerial115200(context, dev) ?: error("Failed to claim USB-OTG serial interface")
        serial.use { s ->
            val cfg = buildRNodeConfigKiss(freqHz, bandwidthHz, spreadingFactor, 5, txPowerDbm)
            s.conn.bulkTransfer(s.epOut, cfg, cfg.size, 2000)
            var offset = 0
            val chunkMax = s.epOut.maxPacketSize.coerceIn(64, 512)
            while (offset < kissBytes.size) {
                val len = (kissBytes.size - offset).coerceAtMost(chunkMax)
                val slice = kissBytes.copyOfRange(offset, offset + len)
                val sent = s.conn.bulkTransfer(s.epOut, slice, slice.size, 3000)
                if (sent <= 0) error("USB-OTG bulkTransfer TX stalled at offset=$offset")
                offset += sent
            }
            loraTxCount.incrementAndGet()
            ShadowDebugTrace.net("LORA_USB", "tx_ok", "bytes=$offset freq=$freqHz sf=$spreadingFactor")
            offset
        }
    }

    /**
     * Direct Chat Queue -> LoRa Pipeline (`Y8`):
     * Exports pending encrypted DTN bundles from the Rust vault, encodes into RS-FEC KISS frames,
     * and transmits via USB-OTG RNode (preferred when attached) or TCP-KISS TNC!
     */
    fun sendQueuedMessagesOverLora(
        context: Context,
        tcpHost: String?,
        tcpPort: Int,
        meshChannelKeyHex: String,
        freqHz: Long = 868_100_000L,
        bandwidthHz: Int = 125_000,
        spreadingFactor: Int = 8,
        txPowerDbm: Int = 14,
    ): Result<Int> = runCatching {
        if (!VaultSessionManager.isUnlocked()) error("Vault is locked")
        val bundleResp = ShadowCoreBridge.exportDtnMeshBundle("")
        if (bundleResp.optString("status") != "ok") {
            error(bundleResp.optString("message", "No pending DTN bundle to transmit"))
        }
        val bundleB64 = bundleResp.optJSONObject("data")?.optString("bundle_b64").orEmpty()
        if (bundleB64.isBlank()) error("Empty DTN outbox bundle")
        val encodeResp = ShadowCoreBridge.loraEncodeKissFrames(bundleB64, meshChannelKeyHex)
        if (encodeResp.optString("status") != "ok") {
            error(encodeResp.optString("message", "LoRa KISS encode failed"))
        }
        val kissB64 = encodeResp.optJSONObject("data")?.optString("kiss_stream_b64").orEmpty()
        val kissBytes = Base64.decode(kissB64, Base64.NO_WRAP)

        val usbDev = findAttachedUsbRNode(context)
        if (usbDev != null) {
            transmitKissOverUsbOtg(context, kissBytes, freqHz, bandwidthHz, spreadingFactor, txPowerDbm).getOrThrow()
        } else if (!tcpHost.isNullOrBlank()) {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(tcpHost, tcpPort), 4000)
                sock.getOutputStream().write(kissBytes)
                sock.getOutputStream().flush()
            }
            loraTxCount.incrementAndGet()
            ShadowDebugTrace.net("LORA_TCP", "tx_queued_ok", "host=$tcpHost:$tcpPort bytes=${kissBytes.size}")
            kissBytes.size
        } else {
            error("No USB-OTG RNode or TCP-KISS TNC endpoint configured")
        }
    }

    /**
     * Start continuous inbound LoRa KISS receiver (USB-OTG RNode or TCP-KISS TNC) feeding
     * decoded encrypted DTN bundles straight into `ShadowCoreBridge.ingestDtnMeshBundle`!
     */
    fun startLoraInboundListener(
        context: Context,
        scope: CoroutineScope,
        tcpHost: String?,
        tcpPort: Int,
        meshChannelKeyHex: String,
    ) {
        if (!VaultSessionManager.isUnlocked()) return
        if (!listenerRunning.compareAndSet(false, true)) return
        val appCtx = context.applicationContext
        inboundJob = scope.launch(Dispatchers.IO) {
            try {
                while (isActive && listenerRunning.get() && VaultSessionManager.isUnlocked()) {
                    val usbDev = findAttachedUsbRNode(appCtx)
                    if (usbDev != null) {
                        val serial = openUsbOtgSerial115200(appCtx, usbDev)
                        if (serial != null) {
                            serial.use { s ->
                                val buf = ByteArray(1024)
                                val acc = ByteArrayOutputStream()
                                while (isActive && listenerRunning.get() && VaultSessionManager.isUnlocked()) {
                                    val n = s.conn.bulkTransfer(s.epIn, buf, buf.size, 1500)
                                    if (n > 0) {
                                        acc.write(buf, 0, n)
                                        if (buf[n - 1] == KISS_FEND && acc.size() >= 32) {
                                            val rawKiss = acc.toByteArray()
                                            acc.reset()
                                            decodeAndIngestKissStream(scope, rawKiss, meshChannelKeyHex, "usb_otg")
                                        }
                                    }
                                }
                            }
                            continue
                        }
                    }
                    if (!tcpHost.isNullOrBlank()) {
                        runBestEffort("lora_tcp_rx") {
                            Socket().use { sock ->
                                sock.connect(InetSocketAddress(tcpHost, tcpPort), 3000)
                                sock.soTimeout = 2000
                                val inp = sock.getInputStream()
                                val buf = ByteArray(2048)
                                val acc = ByteArrayOutputStream()
                                while (isActive && listenerRunning.get() && VaultSessionManager.isUnlocked()) {
                                    val n = try {
                                        inp.read(buf)
                                    } catch (_: java.net.SocketTimeoutException) {
                                        0
                                    }
                                    if (n < 0) break
                                    if (n > 0) {
                                        acc.write(buf, 0, n)
                                        if (buf[n - 1] == KISS_FEND && acc.size() >= 32) {
                                            val rawKiss = acc.toByteArray()
                                            acc.reset()
                                            decodeAndIngestKissStream(scope, rawKiss, meshChannelKeyHex, "tcp_kiss")
                                        }
                                    }
                                }
                            }
                        }
                    }
                    delay(3_000L)
                }
            } finally {
                listenerRunning.set(false)
            }
        }
    }

    private fun decodeAndIngestKissStream(
        scope: CoroutineScope,
        rawKiss: ByteArray,
        meshChannelKeyHex: String,
        via: String,
    ) {
        scope.launch(ShadowDispatchers.NetworkSyncIo) {
            val dec = ShadowCoreBridge.loraDecodeKissFrames(
                Base64.encodeToString(rawKiss, Base64.NO_WRAP),
                meshChannelKeyHex,
            )
            if (dec.optString("status") == "ok") {
                val payloadB64 = dec.optJSONObject("data")?.optString("payload_b64").orEmpty()
                if (payloadB64.isNotBlank()) {
                    ShadowCoreBridge.ingestDtnMeshBundle(payloadB64)
                    val total = loraRxCount.incrementAndGet()
                    ShadowDebugTrace.net("LORA_RX", "ingested", "via=$via total=$total")
                }
            }
        }
    }

    fun stopLoraInboundListener() {
        listenerRunning.set(false)
        inboundJob?.cancel()
        inboundJob = null
    }

    /**
     * Encode an encrypted payload through Rust `shadow-stego` LoRa RS-FEC KISS framing, transmit
     * over a live TCP-KISS TNC link (`host:port`), and read/decode any returned KISS frames!
     */
    fun roundtripTcpKissFrames(
        host: String,
        port: Int,
        payloadBytes: ByteArray,
        meshChannelKeyHex: String,
    ): Result<ByteArray> {
        return runCatching {
            val encodeResp = ShadowCoreBridge.loraEncodeKissFrames(
                Base64.encodeToString(payloadBytes, Base64.NO_WRAP),
                meshChannelKeyHex,
            )
            if (encodeResp.optString("status") != "ok") {
                error(encodeResp.optString("message", "LoRa KISS encode failed"))
            }
            val kissB64 = encodeResp.optJSONObject("data")?.optString("kiss_stream_b64").orEmpty()
            val kissBytes = Base64.decode(kissB64, Base64.NO_WRAP)
            ShadowDebugTrace.net("LORA_KISS", "tx", "host=$host:$port kissBytes=${kissBytes.size}")

            val rxStream = ByteArrayOutputStream()
            Socket().use { sock ->
                sock.connect(InetSocketAddress(host, port), 4000)
                sock.soTimeout = 4000
                val out = sock.getOutputStream()
                out.write(kissBytes)
                out.flush()
                val inp = sock.getInputStream()
                val buf = ByteArray(4096)
                while (true) {
                    val n = try {
                        inp.read(buf)
                    } catch (_: java.net.SocketTimeoutException) {
                        -1
                    }
                    if (n <= 0) break
                    rxStream.write(buf, 0, n)
                    if (rxStream.size() >= kissBytes.size) break
                }
            }
            val rxBytes = rxStream.toByteArray()
            if (rxBytes.isEmpty()) error("No KISS frames returned from RNode TNC at $host:$port")
            val decodeResp = ShadowCoreBridge.loraDecodeKissFrames(
                Base64.encodeToString(rxBytes, Base64.NO_WRAP),
                meshChannelKeyHex,
            )
            if (decodeResp.optString("status") != "ok") {
                error(decodeResp.optString("message", "LoRa KISS decode failed"))
            }
            val recoveredB64 = decodeResp.optJSONObject("data")?.optString("payload_b64").orEmpty()
            val recovered = Base64.decode(recoveredB64, Base64.NO_WRAP)
            ShadowDebugTrace.net("LORA_KISS", "rx_decoded", "bytes=${recovered.size}")
            recovered
        }
    }
}
