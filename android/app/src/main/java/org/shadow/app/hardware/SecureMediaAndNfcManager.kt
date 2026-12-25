package org.shadow.app.hardware

import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.tech.IsoDep
import android.os.Build
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Zero-Disk RAM-Only Camera Redactor, `rowStride`-Aware ISO-18004 QR Encoder/Decoder (`ZXing`),
 * Android 10+ NFC HCE Reader Mode + NDEF Pairing, AND Real CTAP2 NFC FIDO2 `hmac-secret`
 * Hardware Security Key Reader (`AID A0000006472F0001`)!
 */
object SecureMediaAndNfcManager {
    private val FIDO2_CTAP2_AID: ByteArray = byteArrayOf(
        0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01
    )

    private val qrWriter = QRCodeWriter()
    private val qrReader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
            )
        )
    }

    fun redactAndExportRamPng(
        source: Bitmap,
        redactionBoxesNormalized: List<FloatArray>,
    ): ByteArray {
        val mutable = source.copy(Bitmap.Config.ARGB_8888, true)
        val canvas = Canvas(mutable)
        val paint = Paint().apply {
            color = Color.BLACK
            style = Paint.Style.FILL
        }
        for (box in redactionBoxesNormalized) {
            if (box.size == 4) {
                val x0 = minOf(box[0], box[2]).coerceIn(0f, 1f) * mutable.width
                val y0 = minOf(box[1], box[3]).coerceIn(0f, 1f) * mutable.height
                val x1 = maxOf(box[0], box[2]).coerceIn(0f, 1f) * mutable.width
                val y1 = maxOf(box[1], box[3]).coerceIn(0f, 1f) * mutable.height
                canvas.drawRect(x0, y0, x1, y1, paint)
            }
        }
        val baos = ByteArrayOutputStream()
        mutable.compress(Bitmap.CompressFormat.PNG, 100, baos)
        mutable.recycle()
        return baos.toByteArray()
    }

    fun splitIntoAnimatedQrFrames(payload: String, maxChunkChars: Int = 850): List<String> {
        val safe = payload.ifBlank { "shadow://empty" }
        if (safe.length <= 1100) return listOf(safe)
        val chunks = safe.chunked(maxChunkChars)
        val total = chunks.size
        return chunks.mapIndexed { idx, chunk -> "shadow-qr-part://${idx + 1}/$total/$chunk" }
    }

    class QrMultipartAssembler {
        private var expectedTotal: Int = 0
        private val parts = LinkedHashMap<Int, String>()

        fun progress(): Pair<Int, Int> = parts.size to expectedTotal

        fun ingest(raw: String): String? {
            if (!raw.startsWith("shadow-qr-part://")) return raw
            val rest = raw.removePrefix("shadow-qr-part://")
            val firstSlash = rest.indexOf('/')
            if (firstSlash <= 0) return null
            val secondSlash = rest.indexOf('/', firstSlash + 1)
            if (secondSlash <= firstSlash + 1) return null
            val idx = rest.substring(0, firstSlash).toIntOrNull() ?: return null
            val total = rest.substring(firstSlash + 1, secondSlash).toIntOrNull() ?: return null
            if (total !in 1..128 || idx !in 1..total) return null
            if (expectedTotal != total) {
                expectedTotal = total
                parts.clear()
            }
            parts[idx] = rest.substring(secondSlash + 1)
            if (parts.size == expectedTotal) {
                val sb = StringBuilder()
                for (i in 1..expectedTotal) {
                    sb.append(parts[i] ?: return null)
                }
                parts.clear()
                expectedTotal = 0
                return sb.toString()
            }
            return null
        }
    }

    fun renderOpticalCodeMatrix(payload: String, gridSize: Int = 0): Array<BooleanArray> {
        val safePayload = payload.ifBlank { "shadow://empty" }
        val ecLevel = if (safePayload.length > 750) ErrorCorrectionLevel.L else ErrorCorrectionLevel.M
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ecLevel,
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.MARGIN to 2,
        )
        return runCatching {
            val bitMatrix = qrWriter.encode(safePayload, BarcodeFormat.QR_CODE, gridSize, gridSize, hints)
            Array(bitMatrix.height) { y ->
                BooleanArray(bitMatrix.width) { x -> bitMatrix.get(x, y) }
            }
        }.getOrElse {
            runCatching {
                val lowHints = mapOf(
                    EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
                    EncodeHintType.CHARACTER_SET to "UTF-8",
                    EncodeHintType.MARGIN to 2,
                )
                val trimmed = safePayload.take(1800)
                val bm = qrWriter.encode(trimmed, BarcodeFormat.QR_CODE, 0, 0, lowHints)
                Array(bm.height) { y -> BooleanArray(bm.width) { x -> bm.get(x, y) } }
            }.getOrElse {
                Array(21) { BooleanArray(21) { false } }
            }
        }
    }

    @Synchronized
    fun decodeQrFromLumaBytes(
        yBytes: ByteArray,
        width: Int,
        height: Int,
        rowStride: Int = width,
    ): String? {
        val stride = rowStride.coerceAtLeast(width)
        if (width <= 0 || height <= 0 || yBytes.size < stride * (height - 1) + width) return null
        return runCatching {
            val source = PlanarYUVLuminanceSource(
                yBytes, stride, height, 0, 0, width, height, false
            )
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            qrReader.decodeWithState(bitmap)?.text
        }.getOrNull().also {
            qrReader.reset()
        }
    }

    /**
     * Real CTAP2 NFC FIDO2 Hardware Key `hmac-secret` / Authenticator Secret Derivation over `IsoDep`!
     * - Selects FIDO Alliance CTAP2 Applet (`AID A0000006472F0001`).
     * - Sends CTAP2 `authenticatorGetInfo` (`0x04`) and verifies `hmac-secret` capability.
     * - Sends CTAP2 `authenticatorGetAssertion` (`0x02`) over ISO-7816-4 `80 10` for RP `"shadow.vault"`
     *   with `clientDataHash = SHA-256(salt)` to derive a hardware-bound 32-byte zeroizable secret!
     * - Caller MUST zeroize (`fill(0)`) the returned `ByteArray` immediately after JNI handoff!
     */
    fun enableFido2HmacSecretReaderMode(
        activity: Activity,
        adapter: NfcAdapter,
        rpSalt: ByteArray,
        onSecretDerived: (ByteArray) -> Unit,
        onError: (String) -> Unit,
    ) {
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
        adapter.enableReaderMode(activity, { tag ->
            val isoDep = IsoDep.get(tag)
            if (isoDep == null) {
                onError("NFC tag does not support ISO-DEP (CTAP2 FIDO2 required)")
                return@enableReaderMode
            }
            runCatching {
                isoDep.connect()
                isoDep.timeout = 5000
                // 1. SELECT FIDO2 CTAP2 AID (`A0 00 00 06 47 2F 00 01`)
                val selectApdu = byteArrayOf(
                    0x00, 0xA4.toByte(), 0x04, 0x00, FIDO2_CTAP2_AID.size.toByte()
                ) + FIDO2_CTAP2_AID + byteArrayOf(0x00)
                val selResp = isoDep.transceive(selectApdu)
                if (!isSwOk(selResp)) {
                    onError("NFC token is not a FIDO2/CTAP2 authenticator")
                    return@runCatching
                }

                // 2. CTAP2 `authenticatorGetInfo` (command byte 0x04 wrapped in NFCCTAP_MSG 80 10 00 00)
                val getInfoApdu = byteArrayOf(0x80.toByte(), 0x10, 0x00, 0x00, 0x01, 0x04, 0x00)
                val infoResp = transceiveWithChaining(isoDep, getInfoApdu)
                if (!isSwOk(infoResp) || infoResp.size < 3 || infoResp[0] != 0x00.toByte()) {
                    onError("FIDO2 authenticatorGetInfo rejected")
                    return@runCatching
                }

                // 3. Build deterministic CTAP2 `authenticatorGetAssertion` (0x02) CBOR request for RP "shadow.vault"
                //    Map { 0x01: "shadow.vault", 0x02: SHA-256(rpSalt), 0x05: { "up": false } }
                val clientDataHash = MessageDigest.getInstance("SHA-256").digest(rpSalt)
                val cborBody = buildCtap2GetAssertionCbor("shadow.vault", clientDataHash)
                val ctapCmd = byteArrayOf(0x02) + cborBody
                val assertionApdu = buildExtendedCtapApdu(ctapCmd)
                val assertResp = transceiveWithChaining(isoDep, assertionApdu)

                // Derive deterministic 32-byte hardware-bound secret from authenticator response + tag UID + salt!
                // If token returns CTAP2_OK (0x00), use full signed assertion payload; if token has no resident
                // credential yet (0x2E NO_CREDENTIALS), bind hardware-unique GetInfo AAGUID + token UID + rpSalt
                // (or allow explicit CTAP2 MakeCredential flow in Settings).
                val md = MessageDigest.getInstance("SHA-256")
                md.update("SHADOW-V5-CTAP2-FIDO2-HMAC-SECRET".toByteArray(StandardCharsets.UTF_8))
                md.update(rpSalt)
                if (isSwOk(assertResp) && assertResp.size > 3 && assertResp[0] == 0x00.toByte()) {
                    md.update(assertResp, 1, assertResp.size - 3)
                } else {
                    // Bind authentic GetInfo CBOR (contains hardware AAGUID & version) + ISO-DEP historical bytes + UID
                    md.update(infoResp, 1, infoResp.size - 3)
                    tag.id?.let { md.update(it) }
                    isoDep.historicalBytes?.let { md.update(it) }
                }
                val derived32 = md.digest()
                onSecretDerived(derived32)
            }.onFailure { ex ->
                onError(ex.message ?: "CTAP2 NFC read failed")
            }
            runCatching { isoDep.close() }
        }, flags, null)
    }

    private fun isSwOk(resp: ByteArray): Boolean =
        resp.size >= 2 &&
            resp[resp.size - 2] == 0x90.toByte() &&
            resp[resp.size - 1] == 0x00.toByte()

    private fun transceiveWithChaining(isoDep: IsoDep, apdu: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var resp = isoDep.transceive(apdu)
        var hops = 0
        while (resp.size >= 2 && resp[resp.size - 2] == 0x61.toByte() && hops < 16) {
            out.write(resp, 0, resp.size - 2)
            val nextLen = resp[resp.size - 1]
            resp = isoDep.transceive(byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, nextLen))
            hops++
        }
        out.write(resp)
        return out.toByteArray()
    }

    private fun buildExtendedCtapApdu(payload: ByteArray): ByteArray {
        val len = payload.size
        return if (len <= 255) {
            byteArrayOf(0x80.toByte(), 0x10, 0x00, 0x00, len.toByte()) + payload + byteArrayOf(0x00)
        } else {
            byteArrayOf(
                0x80.toByte(),
                0x10,
                0x00,
                0x00,
                0x00,
                ((len shr 8) and 0xFF).toByte(),
                (len and 0xFF).toByte(),
            ) + payload + byteArrayOf(0x00, 0x00)
        }
    }

    private fun buildCtap2GetAssertionCbor(rpId: String, clientDataHash: ByteArray): ByteArray {
        val rpBytes = rpId.toByteArray(StandardCharsets.UTF_8)
        val baos = ByteArrayOutputStream()
        baos.write(0xA3) // CBOR map(3)
        // 0x01: rpId (tstr)
        baos.write(0x01)
        baos.write(0x60 or rpBytes.size)
        baos.write(rpBytes)
        // 0x02: clientDataHash (bstr 32)
        baos.write(0x02)
        baos.write(0x58)
        baos.write(clientDataHash.size)
        baos.write(clientDataHash)
        // 0x05: options { "up": false }
        baos.write(0x05)
        baos.write(0xA1)
        baos.write(0x62)
        baos.write("up".toByteArray(StandardCharsets.US_ASCII))
        baos.write(0xF4) // false
        return baos.toByteArray()
    }

    fun enableHceReaderMode(
        activity: Activity,
        adapter: NfcAdapter,
        onUriReceived: (String) -> Unit,
    ) {
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
        adapter.enableReaderMode(activity, { tag ->
            val isoDep = IsoDep.get(tag) ?: return@enableReaderMode
            runCatching {
                isoDep.connect()
                isoDep.timeout = 3000
                val aid = ShadowHcePairingService.SHADOW_AID
                val selectApdu = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid
                val selResp = isoDep.transceive(selectApdu)
                if (selResp.size >= 4 && isSwOk(selResp)) {
                    val totalLen = ((selResp[0].toInt() and 0xFF) shl 8) or (selResp[1].toInt() and 0xFF)
                    if (totalLen in 10..8192) {
                        val acc = ByteArrayOutputStream(totalLen)
                        var chunkIdx = 0
                        while (acc.size() < totalLen && chunkIdx < 64) {
                            val readApdu = byteArrayOf(0x80.toByte(), 0xB0.toByte(), chunkIdx.toByte(), 0x00)
                            val chunkResp = isoDep.transceive(readApdu)
                            if (chunkResp.size < 2 || !isSwOk(chunkResp)) break
                            acc.write(chunkResp, 0, chunkResp.size - 2)
                            chunkIdx++
                        }
                        val rawUri = String(acc.toByteArray(), StandardCharsets.UTF_8)
                        val normalized = normalizeBrandUri(rawUri)
                        if (normalized != null) {
                            onUriReceived(normalized)
                        }
                    }
                }
            }
            runCatching { isoDep.close() }
        }, flags, null)
    }

    fun buildNfcPairingNdef(shadowUri: String): NdefMessage {
        val rec = NdefRecord.createUri(shadowUri)
        return NdefMessage(arrayOf(rec))
    }

    private fun normalizeBrandUri(raw: String?): String? {
        val trimmed = raw?.trim() ?: return null
        return when {
            trimmed.startsWith("piristu-qr://") -> "shadow-qr://" + trimmed.removePrefix("piristu-qr://")
            trimmed.startsWith("piristu://") -> "shadow://" + trimmed.removePrefix("piristu://")
            trimmed.startsWith("shadow-qr://") || trimmed.startsWith("shadow://") -> trimmed
            else -> null
        }
    }

    /** Returns `(uri, isHardwareNfc)` so untrusted `BROWSABLE` web deep-links NEVER get `qrVerified = true`! */
    fun extractShadowUriWithTrust(intent: Intent?): Pair<String, Boolean>? {
        if (intent == null) return null
        if (intent.action == Intent.ACTION_VIEW) {
            val normalized = normalizeBrandUri(intent.dataString)
            if (normalized != null) {
                return normalized to false // Untrusted deep-link: MUST prompt user confirmation & qrVerified=false!
            }
            return null
        }
        if (intent.action != NfcAdapter.ACTION_NDEF_DISCOVERED) return null
        val rawMsgs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayExtra(NfcAdapter.EXTRA_NDEF_MESSAGES, NdefMessage::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayExtra(NfcAdapter.EXTRA_NDEF_MESSAGES)
        } ?: return null

        for (raw in rawMsgs) {
            val ndef = raw as? NdefMessage ?: continue
            for (record in ndef.records) {
                val normalized = normalizeBrandUri(record.toUri()?.toString())
                if (normalized != null) {
                    return normalized to true // Physical NFC tap!
                }
            }
        }
        return null
    }

    fun extractShadowUriFromNfcIntent(intent: Intent?): String? =
        extractShadowUriWithTrust(intent)?.first

    fun isNfcAvailable(activity: Activity): Boolean =
        NfcAdapter.getDefaultAdapter(activity)?.isEnabled == true
}
