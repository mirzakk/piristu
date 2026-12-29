package org.shadow.app.hardware

import android.content.Context
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.util.Base64
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.security.ShadowDebugTrace
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Real Android RNode / SX1262 LoRa KISS TNC Driver (`RNodeLoraTransport`).
 *
 * Supports:
 * 1. Android USB-OTG serial RNode hardware discovery (`UsbManager` VID/PID enumeration for CP210x /
 *    CH340 / FTDI / ESP32-S3 RNode boards).
 * 2. Standard TCP-KISS TNC transport (`host:port`, default `127.0.0.1:8001`) carrying authentic
 *    Rust `shadow-stego` Reed-Solomon FEC + encrypted-header KISS frames (`0xC0` FEND / `0xDB` FESC)!
 */
object RNodeLoraTransport {
    private val KNOWN_RNODE_USB_VIDS = setOf(
        0x10C4, // Silicon Labs CP210x (Heltec / LilyGO TTGO LoRa32)
        0x1A86, // WCH CH340/CH9102
        0x0403, // FTDI
        0x303A, // Espressif ESP32-S3 native USB CDC (RNode)
        0x239A, // Adafruit Feather LoRa
    )

    fun listAttachedUsbRNodeDevices(context: Context): List<String> {
        val mgr = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return emptyList()
        return mgr.deviceList.values
            .filter { dev: UsbDevice -> dev.vendorId in KNOWN_RNODE_USB_VIDS }
            .map { dev -> "${dev.productName ?: "RNode"} (VID=0x${dev.vendorId.toString(16)}, PID=0x${dev.productId.toString(16)})" }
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
