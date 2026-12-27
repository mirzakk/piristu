package org.shadow.app.hardware

import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import androidx.core.graphics.createBitmap
import androidx.core.graphics.scale
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.tech.IsoDep
import android.nfc.tech.Ndef
import android.os.Build
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Zero-Disk RAM-Only Camera Redactor, `rowStride`-Aware ISO-18004 QR Encoder/Decoder (`ZXing`),
 * Android 10+ Unified NFC HCE + NDEF Reader Mode Pairing, AND Real Deterministic CTAP2 NFC FIDO2
 * `hmac-secret` Hardware Security Key Derivation (`AID A0000006472F0001`)!
 */
object SecureMediaAndNfcManager {
    private val FIDO2_CTAP2_AID: ByteArray = byteArrayOf(
        0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01
    )

    private val qrWriter = QRCodeWriter()
    private val qrReader = QRCodeReader()
    private val qrDecodeHints: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
        DecodeHintType.ALSO_INVERTED to true,
    )

    enum class PairingUriKind {
        CONTACT_COMPACT,
        CONTACT_FULL,
        GROUP_COMPACT,
        GROUP_FULL,
        AIRGAP_DROPLET,
        MULTIPART_FRAME,
        UNKNOWN,
    }

    private val PAIRING_PREFIXES = listOf(
        "piristu://i/",
        "shadow://i/",
        "piristu://invite/",
        "shadow://invite/",
        "piristu://g/",
        "shadow://g/",
        "piristu://group-join/",
        "shadow://group-join/",
        "piristu-qr://",
        "shadow-qr://",
        "piristu-qr-part://",
        "shadow-qr-part://",
    )

    /**
     * Extract a Piristu/Shadow pairing URI even when embedded inside chat prose
     * (e.g. `"Add me on Piristu:\npiristu://i/Aw... merhaba"`) or hard-wrapped across lines.
     * - Strictly ASCII base64url characters (`A-Za-z0-9-_=`, plus `/` only for `*-qr://` / `*-qr-part://`).
     * - NEVER bridges spaces (`' '`) or tabs (`'\t'`), preventing trailing chat words from corrupting URIs.
     * - Only bridges CR/LF when the next line starts with >= 32 unbroken ASCII base64url chars.
     */
    fun extractPairingUri(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val lower = raw.lowercase()
        var bestPos = Int.MAX_VALUE
        var bestPrefix: String? = null
        for (pfx in PAIRING_PREFIXES) {
            val pos = lower.indexOf(pfx)
            if (pos >= 0 && pos < bestPos) {
                bestPos = pos
                bestPrefix = pfx
            }
        }
        val matchedPrefix = bestPrefix ?: return null
        val allowSlash = matchedPrefix.contains("-qr://") || matchedPrefix.contains("-qr-part://")
        fun isAsciiB64Char(ch: Char): Boolean =
            ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' ||
                ch == '-' || ch == '_' || ch == '=' ||
                (allowSlash && (ch == '/' || ch == '+'))
        fun isAsciiB64Unpadded(ch: Char): Boolean =
            ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' ||
                ch == '-' || ch == '_' ||
                (allowSlash && (ch == '/' || ch == '+'))

        val rest = raw.substring(bestPos + matchedPrefix.length)
        val sb = StringBuilder(rest.length.coerceAtMost(2048))
        var i = 0
        while (i < rest.length) {
            val ch = rest[i]
            if (isAsciiB64Char(ch)) {
                sb.append(ch)
            } else if (ch == '\r' || ch == '\n') {
                // Bridge CR/LF ONLY for genuine hard-wrapped base64 blocks (>= 32 unbroken ASCII b64 chars)
                var j = i
                while (j < rest.length && (rest[j] == '\r' || rest[j] == '\n')) j++
                var run = 0
                while (j + run < rest.length && isAsciiB64Unpadded(rest[j + run])) run++
                val afterRun = if (j + run < rest.length) rest[j + run] else null
                val cleanWrap = run >= 32 &&
                    (afterRun == null || afterRun == '\r' || afterRun == '\n' || afterRun == '=' ||
                        afterRun == ' ' || afterRun == '\t' || afterRun == '.' || afterRun == ',' ||
                        afterRun == '!' || afterRun == '?')
                if (sb.isNotEmpty() && cleanWrap) {
                    i = j - 1
                } else {
                    break
                }
            } else {
                break
            }
            i++
        }
        if (sb.isEmpty()) return null
        val cleanPayload = if (allowSlash) {
            sb.toString()
        } else {
            sb.toString().trimEnd('=')
        }
        if (cleanPayload.isEmpty()) return null
        return matchedPrefix + cleanPayload
    }

    fun classifyPairingUri(raw: String?): PairingUriKind {
        val uri = extractPairingUri(raw) ?: return PairingUriKind.UNKNOWN
        val lower = uri.lowercase()
        return when {
            lower.startsWith("piristu://i/") || lower.startsWith("shadow://i/") -> PairingUriKind.CONTACT_COMPACT
            lower.startsWith("piristu://invite/") || lower.startsWith("shadow://invite/") -> PairingUriKind.CONTACT_FULL
            lower.startsWith("piristu://g/") || lower.startsWith("shadow://g/") -> PairingUriKind.GROUP_COMPACT
            lower.startsWith("piristu://group-join/") || lower.startsWith("shadow://group-join/") -> PairingUriKind.GROUP_FULL
            lower.startsWith("piristu-qr://") || lower.startsWith("shadow-qr://") -> PairingUriKind.AIRGAP_DROPLET
            lower.startsWith("piristu-qr-part://") || lower.startsWith("shadow-qr-part://") -> PairingUriKind.MULTIPART_FRAME
            else -> PairingUriKind.UNKNOWN
        }
    }

    fun redactAndExportRamPng(
        source: Bitmap,
        redactionBoxesNormalized: List<FloatArray>,
    ): ByteArray {
        if (source.isRecycled) return ByteArray(0)
        val mutable = source.copy(Bitmap.Config.ARGB_8888, true) ?: return ByteArray(0)
        try {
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
            val ok = mutable.compress(Bitmap.CompressFormat.PNG, 100, baos)
            return if (ok) baos.toByteArray() else ByteArray(0)
        } finally {
            mutable.recycle()
        }
    }

    fun splitIntoAnimatedQrFrames(payload: String, maxChunkChars: Int = 600): List<String> {
        val safe = payload.ifBlank { "piristu://empty" }
        // Compact invites (~265 chars) and standard links (<= 1,400 chars) ALWAYS render as ONE
        // 100% STATIC QR code — ZERO flickering!
        if (safe.length <= 1400) return listOf(safe)
        val chunks = safe.chunked(maxChunkChars)
        val total = chunks.size
        return chunks.mapIndexed { idx, chunk -> "shadow-qr-part://${idx + 1}/$total/$chunk" }
    }

    class QrMultipartAssembler {
        private var expectedTotal: Int = 0
        private val parts = LinkedHashMap<Int, String>()

        fun progress(): Pair<Int, Int> = parts.size to expectedTotal

        fun reset() {
            expectedTotal = 0
            parts.clear()
        }

        fun ingest(raw: String): String? {
            val rest = when {
                raw.startsWith("shadow-qr-part://") -> raw.removePrefix("shadow-qr-part://")
                raw.startsWith("piristu-qr-part://") -> raw.removePrefix("piristu-qr-part://")
                else -> return raw
            }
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

    /**
     * Render a pixel-perfect ISO-18004 QR matrix with mandatory **4-module quiet zone**
     * (standard ECC `Q` for <= 220 chars, `M` for <= 700 chars, `L` for larger payloads).
     */
    fun renderOpticalCodeMatrix(payload: String, gridSize: Int = 0): Array<BooleanArray> {
        val safePayload = payload.ifBlank { "piristu://empty" }
        val ecLevel = when {
            safePayload.length <= 220 -> ErrorCorrectionLevel.Q
            safePayload.length <= 700 -> ErrorCorrectionLevel.M
            else -> ErrorCorrectionLevel.L
        }
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ecLevel,
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.MARGIN to 4,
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
                    EncodeHintType.MARGIN to 4,
                )
                val trimmed = safePayload.take(1800)
                val bm = qrWriter.encode(trimmed, BarcodeFormat.QR_CODE, 0, 0, lowHints)
                Array(bm.height) { y -> BooleanArray(bm.width) { x -> bm.get(x, y) } }
            }.getOrElse {
                Array(21) { BooleanArray(21) { false } }
            }
        }
    }

    /**
     * Render an **integer-scaled, razor-sharp** QR `Bitmap` (pure `#000000` modules on pure `#FFFFFF`
     * quiet zone, ZERO subpixel blur!) for instant <100 ms scanning on any mobile camera!
     */
    fun renderQrBitmap(payload: String, targetSizePx: Int = 960): Bitmap {
        val matrix = renderOpticalCodeMatrix(payload, 0)
        val rows = matrix.size.coerceAtLeast(1)
        val cols = if (matrix.isNotEmpty()) matrix[0].size.coerceAtLeast(1) else 1
        val sideModules = maxOf(rows, cols)
        val modulePx = (targetSizePx / sideModules).coerceAtLeast(4)
        val bmpSize = sideModules * modulePx
        val pixels = IntArray(bmpSize * bmpSize) { Color.WHITE }
        for (y in 0 until rows) {
            val rowArr = matrix[y]
            val pyBase = y * modulePx
            for (x in 0 until cols) {
                if (rowArr[x]) {
                    val pxBase = x * modulePx
                    for (dy in 0 until modulePx) {
                        val rowOffset = (pyBase + dy) * bmpSize + pxBase
                        for (dx in 0 until modulePx) {
                            pixels[rowOffset + dx] = Color.BLACK
                        }
                    }
                }
            }
        }
        return Bitmap.createBitmap(pixels, bmpSize, bmpSize, Bitmap.Config.ARGB_8888)
    }

    /**
     * Render a high-resolution `1024x1200` branded white-card PNG containing the user's title,
     * razor-sharp integer-scaled static QR code, and Piristu verification footer.
     */
    fun renderShareableQrCardPng(title: String, subtitle: String, payload: String): ByteArray {
        val qrBmp = renderQrBitmap(payload, 860)
        val cardW = 1024
        val cardH = 1220
        val outBmp = createBitmap(cardW, cardH)
        try {
            val canvas = Canvas(outBmp)
            canvas.drawColor(Color.WHITE)

            val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = Color.rgb(15, 23, 42)
                textSize = 46f
                isFakeBoldText = true
                textAlign = Paint.Align.CENTER
            }
            val subPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = Color.rgb(71, 85, 105)
                textSize = 28f
                textAlign = Paint.Align.CENTER
            }
            val footPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                color = Color.rgb(14, 165, 233)
                textSize = 26f
                isFakeBoldText = true
                textAlign = Paint.Align.CENTER
            }
            canvas.drawText(title.take(36), cardW / 2f, 92f, titlePaint)
            canvas.drawText(subtitle.take(54), cardW / 2f, 140f, subPaint)

            val qrLeft = (cardW - qrBmp.width) / 2f
            val qrTop = 185f
            val imgPaint = Paint().apply {
                isFilterBitmap = false
                isDither = false
            }
            canvas.drawBitmap(qrBmp, qrLeft, qrTop, imgPaint)
            canvas.drawText("PIRISTU · Post-Quantum Verified", cardW / 2f, cardH - 58f, footPaint)

            val baos = ByteArrayOutputStream()
            outBmp.compress(Bitmap.CompressFormat.PNG, 100, baos)
            return baos.toByteArray()
        } finally {
            qrBmp.recycle()
            outBmp.recycle()
        }
    }

    private fun tryDecodeLuminance(source: LuminanceSource): String? {
        runCatching {
            val r = qrReader.decode(BinaryBitmap(HybridBinarizer(source)), qrDecodeHints)?.text
            qrReader.reset()
            if (!r.isNullOrBlank()) return r
        }
        qrReader.reset()
        runCatching {
            val r = qrReader.decode(BinaryBitmap(GlobalHistogramBinarizer(source)), qrDecodeHints)?.text
            qrReader.reset()
            if (!r.isNullOrBlank()) return r
        }
        qrReader.reset()
        return null
    }

    /**
     * Multi-pass OEM-safe QR decoder from CameraX Y-plane luminance bytes:
     * 1. Tightly packs `rowStride`/`pixelStride` rows (eliminates Samsung/Xiaomi/Pixel buffer skew!).
     * 2. Pass 1 & 2: Center 68% square viewfinder ROI (`HybridBinarizer` -> `GlobalHistogramBinarizer`).
     * 3. Pass 3 & 4: Full frame (`HybridBinarizer` -> `GlobalHistogramBinarizer` + inverted luminance).
     */
    @Synchronized
    fun decodeQrFromLumaBytes(
        yBytes: ByteArray,
        width: Int,
        height: Int,
        rowStride: Int = width,
        pixelStride: Int = 1,
    ): String? {
        val stride = rowStride.coerceAtLeast(width)
        val pStride = pixelStride.coerceAtLeast(1)
        if (width <= 0 || height <= 0) return null
        val minNeeded = stride * (height - 1) + (width - 1) * pStride + 1
        if (yBytes.size < minNeeded) return null

        val packed = if (stride == width && pStride == 1 && yBytes.size == width * height) {
            yBytes
        } else {
            val out = ByteArray(width * height)
            if (pStride == 1) {
                for (row in 0 until height) {
                    System.arraycopy(yBytes, row * stride, out, row * width, width)
                }
            } else {
                var dst = 0
                for (row in 0 until height) {
                    var src = row * stride
                    for (col in 0 until width) {
                        out[dst++] = yBytes[src]
                        src += pStride
                    }
                }
            }
            out
        }

        try {
            // Fast Pass 1-2: Center 72% square ROI (matches viewfinder, eliminates glare/edges!)
            val roiSide = (minOf(width, height) * 72) / 100
            if (roiSide >= 120) {
                val left = (width - roiSide) / 2
                val top = (height - roiSide) / 2
                val roiSource = PlanarYUVLuminanceSource(
                    packed, width, height, left, top, roiSide, roiSide, false
                )
                tryDecodeLuminance(roiSource)?.let { return it }
            }

            // Pass 3-4: Full frame + inverted (catches off-center, tilted, or dark-mode inverted QR!)
            val fullSource = PlanarYUVLuminanceSource(
                packed, width, height, 0, 0, width, height, false
            )
            tryDecodeLuminance(fullSource)?.let { return it }
            tryDecodeLuminance(fullSource.invert())?.let { return it }

            // Pass 5: Tight 50% center ROI (helps lock onto small/distant QR codes on monitors!)
            val tightSide = (minOf(width, height) * 50) / 100
            if (tightSide >= 100) {
                val tLeft = (width - tightSide) / 2
                val tTop = (height - tightSide) / 2
                val tightSource = PlanarYUVLuminanceSource(
                    packed, width, height, tLeft, tTop, tightSide, tightSide, false
                )
                tryDecodeLuminance(tightSource)?.let { return it }
            }

            // Pass 6: Contrast-stretched center ROI (recovers dim/washed-out backlit phone screens!)
            if (roiSide >= 120) {
                val left = (width - roiSide) / 2
                val top = (height - roiSide) / 2
                val stretched = ByteArray(roiSide * roiSide)
                try {
                    var minL = 255
                    var maxL = 0
                    for (r in 0 until roiSide) {
                        val rowBase = (top + r) * width + left
                        for (c in 0 until roiSide) {
                            val v = packed[rowBase + c].toInt() and 0xFF
                            if (v < minL) minL = v
                            if (v > maxL) maxL = v
                        }
                    }
                    val span = (maxL - minL).coerceAtLeast(1)
                    if (span in 20..220) {
                        var dst = 0
                        for (r in 0 until roiSide) {
                            val rowBase = (top + r) * width + left
                            for (c in 0 until roiSide) {
                                val v = packed[rowBase + c].toInt() and 0xFF
                                stretched[dst++] = (((v - minL) * 255) / span).coerceIn(0, 255).toByte()
                            }
                        }
                        val stretchSrc = PlanarYUVLuminanceSource(
                            stretched, roiSide, roiSide, 0, 0, roiSide, roiSide, false
                        )
                        tryDecodeLuminance(stretchSrc)?.let { return it }
                    }
                } finally {
                    stretched.fill(0)
                }
            }
            return null
        } finally {
            if (packed !== yBytes) packed.fill(0)
            qrReader.reset()
        }
    }

    /**
     * Multi-pass QR decoder from an Android `Bitmap` (used by "Scan from Gallery Image" and tests!).
     * Safely downscales oversized camera/screenshot bitmaps, runs `HybridBinarizer`,
     * `GlobalHistogramBinarizer`, and inverted luminance passes.
     */
    @Synchronized
    fun decodeQrFromBitmap(sourceBitmap: Bitmap): String? {
        if (sourceBitmap.isRecycled || sourceBitmap.width <= 0 || sourceBitmap.height <= 0) return null
        val maxDim = maxOf(sourceBitmap.width, sourceBitmap.height)
        val workBmp = if (maxDim > 1400) {
            val scale = 1400f / maxDim.toFloat()
            sourceBitmap.scale(
                (sourceBitmap.width * scale).toInt().coerceAtLeast(1),
                (sourceBitmap.height * scale).toInt().coerceAtLeast(1),
            )
        } else {
            sourceBitmap
        }
        try {
            val w = workBmp.width
            val h = workBmp.height
            val pixels = IntArray(w * h)
            workBmp.getPixels(pixels, 0, w, 0, 0, w, h)
            val rgbSource = RGBLuminanceSource(w, h, pixels)
            tryDecodeLuminance(rgbSource)?.let { return it }
            tryDecodeLuminance(rgbSource.invert())?.let { return it }
            return null
        } finally {
            if (workBmp !== sourceBitmap) workBmp.recycle()
            qrReader.reset()
        }
    }

    /**
     * OOM-safe two-pass bounded gallery QR decoder (reads <= 32 MiB, computes `inSampleSize`
     * to decode at <= 1600 px, zeroizes temporary bytes, and recycles bitmap cleanly!).
     */
    fun decodeQrFromStreamBounded(inputStream: InputStream, maxBytes: Int = 32 * 1024 * 1024): String? {
        val baos = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        var total = 0
        try {
            while (true) {
                val n = inputStream.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) return null
                baos.write(buf, 0, n)
            }
        } finally {
            buf.fill(0)
        }
        val raw = baos.toByteArray()
        try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(raw, 0, raw.size, bounds)
            val maxEdge = maxOf(bounds.outWidth, bounds.outHeight)
            if (maxEdge <= 0) return null
            var sample = 1
            while (maxEdge / sample > 1600) {
                sample *= 2
            }
            val decodeOpts = BitmapFactory.Options().apply {
                inSampleSize = sample
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            val bmp = BitmapFactory.decodeByteArray(raw, 0, raw.size, decodeOpts) ?: return null
            return try {
                decodeQrFromBitmap(bmp)
            } finally {
                if (!bmp.isRecycled) bmp.recycle()
            }
        } finally {
            raw.fill(0)
        }
    }

    /**
     * Real Deterministic CTAP2 NFC FIDO2 `hmac-secret` Hardware Security Key Derivation over `IsoDep`!
     * - Selects FIDO Alliance CTAP2 Applet (`AID A0000006472F0001`).
     * - Sends CTAP2 `authenticatorGetInfo` (`0x04`) and verifies `"hmac-secret"` extension support.
     * - Performs CTAP2 `authenticatorClientPIN` (`0x06`, `pinProtocol=1`, `getKeyAgreement=0x02`)
     *   ECDH P-256 key agreement to establish `sharedSecret = SHA-256(ECDH)`.
     * - Encrypts deterministic 32-byte `salt1` with AES-256-CBC (zero IV) + HMAC-SHA-256[0..16] auth
     *   and invokes `authenticatorGetAssertion` (`0x02`) with `extensions: { "hmac-secret": ... }`.
     * - Parses `authData` CBOR extensions and decrypts deterministic 32-byte `output1`.
     * - FAIL-CLOSED: NEVER hashes non-deterministic ECDSA signatures/signCount and NEVER falls back
     *   to public `GetInfo`/`tag.id` bytes!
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
            val sensitiveBuffers = ArrayList<ByteArray>(8)
            try {
                isoDep.connect()
                isoDep.timeout = 5000
                // 1. SELECT FIDO2 CTAP2 AID (`A0 00 00 06 47 2F 00 01`)
                val selectApdu = byteArrayOf(
                    0x00, 0xA4.toByte(), 0x04, 0x00, FIDO2_CTAP2_AID.size.toByte()
                ) + FIDO2_CTAP2_AID + byteArrayOf(0x00)
                val selResp = isoDep.transceive(selectApdu)
                if (!isSwOk(selResp)) {
                    onError("NFC token is not a FIDO2/CTAP2 authenticator")
                    return@enableReaderMode
                }

                // 2. CTAP2 `authenticatorGetInfo` (0x04) & verify "hmac-secret" capability
                val getInfoApdu = byteArrayOf(0x80.toByte(), 0x10, 0x00, 0x00, 0x01, 0x04, 0x00)
                val infoResp = transceiveWithChaining(isoDep, getInfoApdu)
                if (!isSwOk(infoResp) || infoResp.size < 4 || infoResp[0] != 0x00.toByte()) {
                    onError("FIDO2 authenticatorGetInfo rejected")
                    return@enableReaderMode
                }
                val infoCbor = decodeCborMap(infoResp, 1, infoResp.size - 2)
                val extensions = infoCbor?.get(2L) as? List<*>
                val hasHmacSecret = extensions?.any { it == "hmac-secret" } == true
                if (!hasHmacSecret) {
                    onError("FIDO2 authenticator does not support deterministic hmac-secret extension")
                    return@enableReaderMode
                }

                // 3. CTAP2 `authenticatorClientPIN` (0x06): pinProtocol=1, subCommand=getKeyAgreement(0x02)
                val getKaCbor = byteArrayOf(
                    0xA2.toByte(), // map(2)
                    0x01, 0x01, // 1: pinProtocol = 1
                    0x02, 0x02, // 2: subCommand = getKeyAgreement (2)
                )
                val getKaResp = transceiveWithChaining(isoDep, buildExtendedCtapApdu(byteArrayOf(0x06) + getKaCbor))
                if (!isSwOk(getKaResp) || getKaResp.size < 4 || getKaResp[0] != 0x00.toByte()) {
                    onError("FIDO2 getKeyAgreement failed (CTAP status 0x%02X)".format(getKaResp.firstOrNull()?.toInt()?.and(0xFF) ?: 0xFF))
                    return@enableReaderMode
                }
                val kaRoot = decodeCborMap(getKaResp, 1, getKaResp.size - 2)
                @Suppress("UNCHECKED_CAST")
                val authCoseKey = kaRoot?.get(1L) as? Map<Any?, Any?>
                val authX = authCoseKey?.get(-2L) as? ByteArray
                val authY = authCoseKey?.get(-3L) as? ByteArray
                if (authX == null || authY == null || authX.size != 32 || authY.size != 32) {
                    onError("Invalid FIDO2 P-256 keyAgreement COSE_Key")
                    return@enableReaderMode
                }

                // 4. Ephemeral P-256 ECDH -> sharedSecret = SHA-256(ECDH raw X)
                val ecSpec = ecP256ParameterSpec()
                val kpg = KeyPairGenerator.getInstance("EC")
                kpg.initialize(ECGenParameterSpec("secp256r1"))
                val platformKp = kpg.generateKeyPair()
                val platformPub = platformKp.public as ECPublicKey
                val platformX = toFixed32(platformPub.w.affineX)
                val platformY = toFixed32(platformPub.w.affineY)

                val authPubSpec = ECPublicKeySpec(
                    ECPoint(BigInteger(1, authX), BigInteger(1, authY)),
                    ecSpec,
                )
                val authPubKey = KeyFactory.getInstance("EC").generatePublic(authPubSpec)
                val ka = KeyAgreement.getInstance("ECDH")
                ka.init(platformKp.private)
                ka.doPhase(authPubKey, true)
                val rawEcdh = ka.generateSecret().also { sensitiveBuffers.add(it) }
                val sharedSecret = MessageDigest.getInstance("SHA-256")
                    .digest(rawEcdh)
                    .also { sensitiveBuffers.add(it) }

                // 5. Encrypt deterministic 32-byte salt1 & compute 16-byte HMAC-SHA-256 auth tag
                val saltMd = MessageDigest.getInstance("SHA-256")
                saltMd.update("SHADOW-V5-CTAP2-HMAC-SECRET-SALT1".toByteArray(StandardCharsets.UTF_8))
                saltMd.update(rpSalt)
                val salt1 = saltMd.digest().also { sensitiveBuffers.add(it) }

                val aesEnc = Cipher.getInstance("AES/CBC/NoPadding")
                aesEnc.init(
                    Cipher.ENCRYPT_MODE,
                    SecretKeySpec(sharedSecret, "AES"),
                    IvParameterSpec(ByteArray(16)),
                )
                val saltEnc = aesEnc.doFinal(salt1).also { sensitiveBuffers.add(it) }
                val hmac = Mac.getInstance("HmacSHA256")
                hmac.init(SecretKeySpec(sharedSecret, "HmacSHA256"))
                val fullMac = hmac.doFinal(saltEnc).also { sensitiveBuffers.add(it) }
                val saltAuth = fullMac.copyOf(16)

                // 6. CTAP2 `authenticatorGetAssertion` (0x02) with `extensions: { "hmac-secret": ... }`
                val clientDataHash = MessageDigest.getInstance("SHA-256").apply {
                    update("SHADOW-V5-CTAP2-ASSERT".toByteArray(StandardCharsets.UTF_8))
                    update(rpSalt)
                }.digest()
                val cborBody = buildCtap2HmacSecretAssertionCbor(
                    rpId = "shadow.vault",
                    clientDataHash = clientDataHash,
                    platformX = platformX,
                    platformY = platformY,
                    saltEnc = saltEnc,
                    saltAuth = saltAuth,
                )
                val assertResp = transceiveWithChaining(isoDep, buildExtendedCtapApdu(byteArrayOf(0x02) + cborBody))
                if (!isSwOk(assertResp) || assertResp.size < 4 || assertResp[0] != 0x00.toByte()) {
                    val status = assertResp.firstOrNull()?.toInt()?.and(0xFF) ?: 0xFF
                    val msg = if (status == 0x2E) {
                        "No resident FIDO2 credential provisioned for shadow.vault (fail-closed)"
                    } else {
                        "FIDO2 hmac-secret assertion rejected (CTAP status 0x%02X)".format(status)
                    }
                    onError(msg)
                    return@enableReaderMode
                }

                // 7. Parse CBOR assertion -> authData -> extensions["hmac-secret"] -> decrypt deterministic output1
                val assertMap = decodeCborMap(assertResp, 1, assertResp.size - 2)
                val authData = assertMap?.get(2L) as? ByteArray
                if (authData == null || authData.size < 37) {
                    onError("FIDO2 assertion missing valid authData")
                    return@enableReaderMode
                }
                val encOutput = extractHmacSecretFromAuthData(authData)
                if (encOutput == null || (encOutput.size != 32 && encOutput.size != 64)) {
                    onError("FIDO2 authenticator returned no deterministic hmac-secret output")
                    return@enableReaderMode
                }
                sensitiveBuffers.add(encOutput)

                val aesDec = Cipher.getInstance("AES/CBC/NoPadding")
                aesDec.init(
                    Cipher.DECRYPT_MODE,
                    SecretKeySpec(sharedSecret, "AES"),
                    IvParameterSpec(ByteArray(16)),
                )
                val decrypted = aesDec.doFinal(encOutput).also { sensitiveBuffers.add(it) }
                val output1 = decrypted.copyOf(32)
                onSecretDerived(output1)
            } catch (ex: Throwable) {
                onError(ex.message ?: "CTAP2 NFC hmac-secret derivation failed")
            } finally {
                for (b in sensitiveBuffers) b.fill(0)
                runCatching { isoDep.close() }
            }
        }, flags, null)
    }

    private fun ecP256ParameterSpec(): ECParameterSpec {
        val params = AlgorithmParameters.getInstance("EC")
        params.init(ECGenParameterSpec("secp256r1"))
        return params.getParameterSpec(ECParameterSpec::class.java)
    }

    private fun toFixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(32)
        if (raw.size >= 32) {
            System.arraycopy(raw, raw.size - 32, out, 0, 32)
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
        }
        return out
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

    private fun writeCborHeader(out: ByteArrayOutputStream, majorType: Int, len: Int) {
        val mt = majorType shl 5
        when {
            len < 24 -> out.write(mt or len)
            len <= 0xFF -> {
                out.write(mt or 24)
                out.write(len)
            }
            else -> {
                out.write(mt or 25)
                out.write((len shr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
    }

    private fun writeCborBytes(out: ByteArrayOutputStream, bytes: ByteArray) {
        writeCborHeader(out, 2, bytes.size)
        out.write(bytes)
    }

    private fun writeCborText(out: ByteArrayOutputStream, text: String) {
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        writeCborHeader(out, 3, bytes.size)
        out.write(bytes)
    }

    private fun buildCtap2HmacSecretAssertionCbor(
        rpId: String,
        clientDataHash: ByteArray,
        platformX: ByteArray,
        platformY: ByteArray,
        saltEnc: ByteArray,
        saltAuth: ByteArray,
    ): ByteArray {
        val baos = ByteArrayOutputStream()
        baos.write(0xA4) // map(4): 1=rpId, 2=clientDataHash, 4=extensions, 5=options
        // 0x01: rpId
        baos.write(0x01)
        writeCborText(baos, rpId)
        // 0x02: clientDataHash (32 bytes)
        baos.write(0x02)
        writeCborBytes(baos, clientDataHash)
        // 0x04: extensions { "hmac-secret": { 1: COSE_Key, 2: saltEnc, 3: saltAuth } }
        baos.write(0x04)
        baos.write(0xA1) // map(1)
        writeCborText(baos, "hmac-secret")
        baos.write(0xA3) // map(3)
        // 1: platform COSE_Key (EC2 P-256 ECDH-ES+HKDF-256)
        baos.write(0x01)
        baos.write(0xA5) // map(5)
        baos.write(0x01); baos.write(0x02) // kty: EC2 (2)
        baos.write(0x03); baos.write(0x38); baos.write(24) // alg: -25 (nint 24 => -1 - 24 = -25)
        baos.write(0x20); baos.write(0x01) // -1 (crv): P-256 (1)
        baos.write(0x21); writeCborBytes(baos, platformX) // -2 (x)
        baos.write(0x22); writeCborBytes(baos, platformY) // -3 (y)
        // 2: saltEnc (32 bytes)
        baos.write(0x02)
        writeCborBytes(baos, saltEnc)
        // 3: saltAuth (16 bytes)
        baos.write(0x03)
        writeCborBytes(baos, saltAuth)
        // 0x05: options { "up": true }
        baos.write(0x05)
        baos.write(0xA1)
        writeCborText(baos, "up")
        baos.write(0xF5) // true
        return baos.toByteArray()
    }

    private fun extractHmacSecretFromAuthData(authData: ByteArray): ByteArray? {
        if (authData.size < 37) return null
        val flags = authData[32].toInt() and 0xFF
        val hasAttestedCred = (flags and 0x40) != 0
        val hasExtensions = (flags and 0x80) != 0
        if (!hasExtensions) return null
        var offset = 37
        if (hasAttestedCred) {
            if (offset + 18 > authData.size) return null
            offset += 16 // AAGUID
            val credIdLen = ((authData[offset].toInt() and 0xFF) shl 8) or (authData[offset + 1].toInt() and 0xFF)
            offset += 2 + credIdLen
            if (offset >= authData.size) return null
            // Skip CBOR-encoded credentialPublicKey
            val dec = CborReader(authData, offset, authData.size)
            dec.readValue() ?: return null
            offset = dec.pos
        }
        val extMap = decodeCborMap(authData, offset, authData.size) ?: return null
        return extMap["hmac-secret"] as? ByteArray
    }

    @Suppress("UNCHECKED_CAST")
    private fun decodeCborMap(data: ByteArray, start: Int, end: Int): Map<Any?, Any?>? {
        if (start < 0 || end > data.size || start >= end) return null
        return runCatching {
            CborReader(data, start, end).readValue() as? Map<Any?, Any?>
        }.getOrNull()
    }

    private class CborReader(
        private val data: ByteArray,
        var pos: Int,
        private val end: Int,
    ) {
        private var depth = 0

        fun readValue(): Any? {
            if (pos >= end || depth > 16) return null
            depth++
            try {
                val initial = data[pos++].toInt() and 0xFF
                val major = initial ushr 5
                val ai = initial and 0x1F
                return when (major) {
                    0 -> readUint(ai)
                    1 -> -1L - (readUint(ai) ?: return null)
                    2 -> {
                        val len = readUint(ai)?.toInt() ?: return null
                        if (len < 0 || pos + len > end) return null
                        val out = data.copyOfRange(pos, pos + len)
                        pos += len
                        out
                    }
                    3 -> {
                        val len = readUint(ai)?.toInt() ?: return null
                        if (len < 0 || pos + len > end) return null
                        val s = String(data, pos, len, StandardCharsets.UTF_8)
                        pos += len
                        s
                    }
                    4 -> {
                        val count = readUint(ai)?.toInt() ?: return null
                        if (count < 0 || count > 256) return null
                        val list = ArrayList<Any?>(count)
                        repeat(count) { list.add(readValue()) }
                        list
                    }
                    5 -> {
                        val count = readUint(ai)?.toInt() ?: return null
                        if (count < 0 || count > 256) return null
                        val map = LinkedHashMap<Any?, Any?>(count)
                        repeat(count) {
                            val k = readValue()
                            val v = readValue()
                            map[k] = v
                        }
                        map
                    }
                    6 -> {
                        readUint(ai) ?: return null
                        readValue()
                    }
                    7 -> when (ai) {
                        20 -> false
                        21 -> true
                        22, 23 -> null
                        24 -> { if (pos >= end) null else (data[pos++].toInt() and 0xFF).toLong() }
                        25 -> { if (pos + 2 > end) null else { pos += 2; 0L } }
                        26 -> { if (pos + 4 > end) null else { pos += 4; 0L } }
                        27 -> { if (pos + 8 > end) null else { pos += 8; 0L } }
                        else -> ai.toLong()
                    }
                    else -> null
                }
            } finally {
                depth--
            }
        }

        private fun readUint(ai: Int): Long? = when {
            ai < 24 -> ai.toLong()
            ai == 24 -> if (pos + 1 > end) null else (data[pos++].toInt() and 0xFF).toLong()
            ai == 25 -> if (pos + 2 > end) null else {
                val v = ((data[pos].toInt() and 0xFF).toLong() shl 8) or
                    (data[pos + 1].toInt() and 0xFF).toLong()
                pos += 2
                v
            }
            ai == 26 -> if (pos + 4 > end) null else {
                val v = ((data[pos].toInt() and 0xFF).toLong() shl 24) or
                    ((data[pos + 1].toInt() and 0xFF).toLong() shl 16) or
                    ((data[pos + 2].toInt() and 0xFF).toLong() shl 8) or
                    (data[pos + 3].toInt() and 0xFF).toLong()
                pos += 4
                v
            }
            ai == 27 -> if (pos + 8 > end) null else {
                var v = 0L
                for (i in 0 until 8) {
                    v = (v shl 8) or (data[pos + i].toInt() and 0xFF).toLong()
                }
                pos += 8
                v
            }
            else -> null
        }
    }

    /**
     * Unified Android 10+ NFC Reader Mode supporting BOTH:
     * 1. ISO-DEP HCE Tap-to-Pair (`ShadowHcePairingService.SHADOW_AID`, strict ISO-7816-4 `Le = 0x00`), AND
     * 2. Physical NDEF Tags carrying `piristu://`, `piristu-qr://`, `shadow://`, or `shadow-qr://` URIs!
     * Eliminates the conflicting `enableForegroundDispatch` + `enableReaderMode` dual registration.
     */
    fun enableHceReaderMode(
        activity: Activity,
        adapter: NfcAdapter,
        onUriReceived: (String) -> Unit,
    ) {
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_NFC_F or
            NfcAdapter.FLAG_READER_NFC_V
        adapter.enableReaderMode(activity, { tag ->
            var handled = false
            val isoDep = IsoDep.get(tag)
            if (isoDep != null) {
                runCatching {
                    isoDep.connect()
                    isoDep.timeout = 3000
                    val aid = ShadowHcePairingService.SHADOW_AID
                    // Case 4 SELECT APDU with explicit Le = 0x00
                    val selectApdu = byteArrayOf(
                        0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()
                    ) + aid + byteArrayOf(0x00)
                    val selResp = isoDep.transceive(selectApdu)
                    if (selResp.size >= 4 && isSwOk(selResp)) {
                        val totalLen = ((selResp[0].toInt() and 0xFF) shl 8) or (selResp[1].toInt() and 0xFF)
                        if (totalLen in 10..65_535) {
                            val acc = ByteArrayOutputStream(totalLen)
                            var chunkIdx = 0
                            while (acc.size() < totalLen && chunkIdx < 255) {
                                // Case 2 READ APDU with explicit Le = 0x00
                                val readApdu = byteArrayOf(
                                    0x80.toByte(), 0xB0.toByte(), chunkIdx.toByte(), 0x00, 0x00
                                )
                                val chunkResp = isoDep.transceive(readApdu)
                                if (chunkResp.size < 2 || !isSwOk(chunkResp)) break
                                acc.write(chunkResp, 0, chunkResp.size - 2)
                                chunkIdx++
                            }
                            val rawUri = String(acc.toByteArray(), StandardCharsets.UTF_8)
                            val normalized = normalizeBrandUri(rawUri)
                            if (normalized != null) {
                                handled = true
                                onUriReceived(normalized)
                            }
                        }
                    }
                }
                runCatching { isoDep.close() }
            }
            if (!handled) {
                val ndef = Ndef.get(tag)
                if (ndef != null) {
                    runCatching {
                        val msg = ndef.cachedNdefMessage ?: run {
                            ndef.connect()
                            ndef.ndefMessage
                        }
                        if (msg != null) {
                            for (record in msg.records) {
                                val normalized = normalizeBrandUri(record.toUri()?.toString())
                                if (normalized != null) {
                                    onUriReceived(normalized)
                                    break
                                }
                            }
                        }
                    }
                    runCatching { ndef.close() }
                }
            }
        }, flags, null)
    }

    fun buildNfcPairingNdef(shadowUri: String): NdefMessage {
        val rec = NdefRecord.createUri(shadowUri)
        return NdefMessage(arrayOf(rec))
    }

    private fun normalizeBrandUri(raw: String?): String? {
        val extracted = extractPairingUri(raw) ?: return null
        return when {
            extracted.startsWith("piristu-qr://") -> "shadow-qr://" + extracted.removePrefix("piristu-qr://")
            extracted.startsWith("piristu://") || extracted.startsWith("shadow://") || extracted.startsWith("shadow-qr://") -> extracted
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
