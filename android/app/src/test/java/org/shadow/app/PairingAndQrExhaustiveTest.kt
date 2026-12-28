package org.shadow.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.hardware.ShadowHcePairingService
import java.nio.charset.StandardCharsets

/**
 * Exhaustive JVM Unit Test Suite for Piristu's Static QR Renderer, Multi-Pass CameraX Luma
 * QR Decoder (OEM strides, off-center, inverted, distant small QR, low-contrast backlit glare,
 * 90/180/270-deg rotation), Invite Link Prose Extractor, Multipart Assembler, and NFC HCE bounds.
 */
class PairingAndQrExhaustiveTest {
    private val sampleCompactContactUri =
        "piristu://i/AwxBbGljZSBUZXN0ZXIRERERERERERERERERERERERERERERERERERERERERERERISIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIjMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMyNE1FU1NVRU5DWV9TSUdfUExBQ0VIT0xERVJfMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTA"
    private val sampleCompactGroupUri =
        "piristu://g/Aw1QaXJpc3R1IE9wcyA1ERERERERERERERERERERERERERERERERERERERERERERISIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIjMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMyNE1FU1NVRU5DWV9TSUdfUExBQ0VIT0xERVJfOTg3NjU0MzIxMDk4NzY1NDMyMTA5ODc2NTQzMjEwOTg3NjU0MzIxMDk4NzY1NDMyMTA"

    /** Render an ISO-18004 QR boolean matrix into a synthetic CameraX Y-plane grayscale frame. */
    private fun renderMatrixToYPlane(
        matrix: Array<BooleanArray>,
        frameW: Int,
        frameH: Int,
        rowStride: Int = frameW,
        pixelStride: Int = 1,
        modulePx: Int = 6,
        offsetX: Int = -1,
        offsetY: Int = -1,
        darkLuma: Int = 12,
        lightLuma: Int = 245,
        bgLuma: Int = 160,
        rotationDeg: Int = 0,
    ): ByteArray {
        val bufSize = rowStride * (frameH - 1) + (frameW - 1) * pixelStride + 1
        val out = ByteArray(bufSize) { bgLuma.toByte() }
        val rows = matrix.size
        val cols = matrix[0].size
        val qrW = cols * modulePx
        val qrH = rows * modulePx
        val startX = if (offsetX >= 0) offsetX else (frameW - qrW) / 2
        val startY = if (offsetY >= 0) offsetY else (frameH - qrH) / 2

        for (r in 0 until rows) {
            for (c in 0 until cols) {
                val (mr, mc) = when (rotationDeg) {
                    90 -> (cols - 1 - c) to r
                    180 -> (rows - 1 - r) to (cols - 1 - c)
                    270 -> c to (rows - 1 - r)
                    else -> r to c
                }
                val luma = (if (matrix[mr][mc]) darkLuma else lightLuma).toByte()
                val py0 = startY + r * modulePx
                val px0 = startX + c * modulePx
                for (dy in 0 until modulePx) {
                    val y = py0 + dy
                    if (y !in 0 until frameH) continue
                    for (dx in 0 until modulePx) {
                        val x = px0 + dx
                        if (x !in 0 until frameW) continue
                        out[y * rowStride + x * pixelStride] = luma
                    }
                }
            }
        }
        return out
    }

    @Test
    fun compactContactAndGroupUrisAlwaysRenderAsSingleStaticQrFrameZeroFlicker() {
        assertTrue("compact contact URI <= 350 chars", sampleCompactContactUri.length <= 350)
        assertTrue("compact group URI <= 350 chars", sampleCompactGroupUri.length <= 350)

        val contactFrames = SecureMediaAndNfcManager.splitIntoAnimatedQrFrames(sampleCompactContactUri)
        assertEquals("compact contact QR MUST be 1 single static frame (ZERO flicker!)", 1, contactFrames.size)
        assertEquals(sampleCompactContactUri, contactFrames[0])

        val groupFrames = SecureMediaAndNfcManager.splitIntoAnimatedQrFrames(sampleCompactGroupUri)
        assertEquals("compact group QR MUST be 1 single static frame (ZERO flicker!)", 1, groupFrames.size)
        assertEquals(sampleCompactGroupUri, groupFrames[0])

        // Even 1,200-char payloads stay single static frame
        val medium = "piristu://i/" + "A".repeat(1200)
        assertEquals(1, SecureMediaAndNfcManager.splitIntoAnimatedQrFrames(medium).size)
    }

    @Test
    fun legacyOversizedPayloadSplitsAndReassemblesOutOfOrderCleanly() {
        val huge = "shadow://invite/" + (0 until 2600).map { "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[it % 64] }.joinToString("")
        val frames = SecureMediaAndNfcManager.splitIntoAnimatedQrFrames(huge)
        assertTrue("oversized payload splits into multiple frames", frames.size >= 4)

        val asm = SecureMediaAndNfcManager.QrMultipartAssembler()
        val shuffled = frames.reversed()
        var recovered: String? = null
        for ((idx, f) in shuffled.withIndex()) {
            val res = asm.ingest(f)
            if (idx < shuffled.lastIndex) {
                assertNull(res)
            } else {
                recovered = res
            }
        }
        assertEquals(huge, recovered)
    }

    @Test
    fun multiPassCameraXLumaDecoderHandlesAllRealWorldConditions() {
        for (payload in listOf(sampleCompactContactUri, sampleCompactGroupUri)) {
            val matrix = SecureMediaAndNfcManager.renderOpticalCodeMatrix(payload, 0)
            assertTrue("ISO-18004 quiet zone included", matrix.size >= 37)

            // 1. Standard 1280x720 centered frame
            val std = renderMatrixToYPlane(matrix, 1280, 720, modulePx = 6)
            assertEquals(payload, SecureMediaAndNfcManager.decodeQrFromLumaBytes(std, 1280, 720))

            // 2. Samsung/Pixel OEM-padded rowStride = 1408!
            val padded = renderMatrixToYPlane(matrix, 1280, 720, rowStride = 1408, modulePx = 6)
            assertEquals(
                payload,
                SecureMediaAndNfcManager.decodeQrFromLumaBytes(padded, 1280, 720, rowStride = 1408, pixelStride = 1)
            )

            // 3. Interleaved pixelStride = 2 buffer!
            val interleaved = renderMatrixToYPlane(matrix, 960, 720, rowStride = 2048, pixelStride = 2, modulePx = 5)
            assertEquals(
                payload,
                SecureMediaAndNfcManager.decodeQrFromLumaBytes(interleaved, 960, 720, rowStride = 2048, pixelStride = 2)
            )

            // 4. Off-center top-left QR (verifying Pass 3 full-frame fallback!)
            val offCenter = renderMatrixToYPlane(matrix, 1280, 720, modulePx = 5, offsetX = 24, offsetY = 24)
            assertEquals(payload, SecureMediaAndNfcManager.decodeQrFromLumaBytes(offCenter, 1280, 720))

            // 5. Inverted dark-mode QR (white modules on black background!)
            val inverted = renderMatrixToYPlane(
                matrix, 1280, 720, modulePx = 6, darkLuma = 245, lightLuma = 12, bgLuma = 10
            )
            assertEquals(payload, SecureMediaAndNfcManager.decodeQrFromLumaBytes(inverted, 1280, 720))

            // 6. Small distant QR (modulePx = 3 inside 1280x720 frame — Pass 5 tight ROI!)
            val smallDistant = renderMatrixToYPlane(matrix, 1280, 720, modulePx = 3)
            assertEquals(payload, SecureMediaAndNfcManager.decodeQrFromLumaBytes(smallDistant, 1280, 720))

            // 7. Washed-out low-contrast backlit glare screen (luma range [105..145] — Pass 6 contrast stretch!)
            val lowContrast = renderMatrixToYPlane(
                matrix, 1280, 720, modulePx = 6, darkLuma = 105, lightLuma = 145, bgLuma = 125
            )
            assertEquals(payload, SecureMediaAndNfcManager.decodeQrFromLumaBytes(lowContrast, 1280, 720))

            // 8. 90°, 180°, 270° rotated QR codes!
            for (deg in listOf(90, 180, 270)) {
                val rotated = renderMatrixToYPlane(matrix, 1280, 720, modulePx = 6, rotationDeg = deg)
                assertEquals(
                    "failed rotated $deg deg",
                    payload,
                    SecureMediaAndNfcManager.decodeQrFromLumaBytes(rotated, 1280, 720)
                )
            }
        }
    }

    @Test
    fun uriExtractorHandlesTurkishEnglishProseLineWrapsUnicodeAndClassifiesEveryKind() {
        // Trailing chat words after spaces MUST NEVER corrupt the base64url payload,
        // and Turkish capital 'İ' (U+0130, which expands to 2 UTF-16 chars under lowercase())
        // MUST NEVER shift substring extraction indices!
        val proseCases = listOf(
            "$sampleCompactContactUri merhaba",
            "$sampleCompactContactUri arkadaslar ekleyin",
            "İşte İSTANBUL İletişim davet linkim: $sampleCompactContactUri merhaba",
            "İİİ $sampleCompactContactUri!",
            "Selam Piristu linkim:\n  $sampleCompactContactUri!\nMerhaba dostum!",
            "Add me: ($sampleCompactContactUri) thanks!",
            sampleCompactContactUri.replace("piristu://i/", "PIRISTU://I/") + " please",
            "${sampleCompactContactUri}şğüöç",
        )
        for (input in proseCases) {
            assertEquals(
                "failed extraction for: $input",
                sampleCompactContactUri,
                SecureMediaAndNfcManager.extractPairingUri(input)
            )
            assertEquals(
                SecureMediaAndNfcManager.PairingUriKind.CONTACT_COMPACT,
                SecureMediaAndNfcManager.classifyPairingUri(input)
            )
        }

        // Group compact link extraction & classification
        val groupProse = "Grubumuza katıl:\n$sampleCompactGroupUri bekliyoruz!"
        assertEquals(sampleCompactGroupUri, SecureMediaAndNfcManager.extractPairingUri(groupProse))
        assertEquals(
            SecureMediaAndNfcManager.PairingUriKind.GROUP_COMPACT,
            SecureMediaAndNfcManager.classifyPairingUri(groupProse)
        )

        // Hard-wrapped 64-col multi-line .shadowcard MUST bridge CR/LF and stop before prose!
        val part1 = "A".repeat(64)
        val part2 = "B".repeat(64)
        val part3 = "C".repeat(48)
        val wrappedCard = "Offline Card:\r\nshadow://invite/$part1\r\n$part2\r\n$part3\r\n\r\nThanks!"
        assertEquals(
            "shadow://invite/$part1$part2$part3",
            SecureMediaAndNfcManager.extractPairingUri(wrappedCard)
        )
        assertEquals(
            SecureMediaAndNfcManager.PairingUriKind.CONTACT_FULL,
            SecureMediaAndNfcManager.classifyPairingUri(wrappedCard)
        )

        // Air-Gap QR & Multipart classifications (including inner `shadow://` colon preservation!)
        assertEquals(
            SecureMediaAndNfcManager.PairingUriKind.AIRGAP_DROPLET,
            SecureMediaAndNfcManager.classifyPairingUri("shadow-qr://v1/abcdef01/1/8/AAECAw==")
        )
        val multipartWithInnerScheme = "shadow-qr-part://1/4/shadow://invite/AbCdEfGhIj123456"
        assertEquals(
            multipartWithInnerScheme,
            SecureMediaAndNfcManager.extractPairingUri("Frame: $multipartWithInnerScheme trailing")
        )
        assertEquals(
            SecureMediaAndNfcManager.PairingUriKind.MULTIPART_FRAME,
            SecureMediaAndNfcManager.classifyPairingUri(multipartWithInnerScheme)
        )

        // Invalid strings MUST return null / UNKNOWN
        for (bad in listOf("", "   ", "https://example.com/invite", "piristu://i/", "merhaba dünya")) {
            assertNull("expected null for: $bad", SecureMediaAndNfcManager.extractPairingUri(bad))
            assertEquals(
                SecureMediaAndNfcManager.PairingUriKind.UNKNOWN,
                SecureMediaAndNfcManager.classifyPairingUri(bad)
            )
        }
    }

    @Test
    fun physicalRealWorldCameraDegradationsDecodeReliably() {
        val w = 1280
        val h = 720
        val matrix = SecureMediaAndNfcManager.renderOpticalCodeMatrix(sampleCompactContactUri, 0)

        // 1. Close-up large-module QR filling the viewfinder (modulePx = 10 -> 2x downsample path!)
        val closeUp = renderMatrixToYPlane(matrix, w, h, modulePx = 10)
        assertEquals(
            "close-up large-module QR failed",
            sampleCompactContactUri,
            SecureMediaAndNfcManager.decodeQrFromLumaBytes(closeUp, w, h)
        )

        // 2. Specular ceiling-lamp glare hotspot (255 highlight patch) on a dim [90..135] phone screen!
        // Naive min/max stretch fails here because max=255; p5..p95 percentile stretch MUST succeed!
        val glareFrame = renderMatrixToYPlane(
            matrix, w, h, modulePx = 6, darkLuma = 90, lightLuma = 135, bgLuma = 110
        )
        for (y in 120 until 170) {
            for (x in 380 until 430) {
                glareFrame[y * w + x] = 255.toByte()
            }
        }
        assertEquals(
            "specular glare + dim screen failed",
            sampleCompactContactUri,
            SecureMediaAndNfcManager.decodeQrFromLumaBytes(glareFrame, w, h)
        )

        // 3. OLED/LCD RGB subpixel moiré interference stripes across the entire frame!
        val moireFrame = renderMatrixToYPlane(matrix, w, h, modulePx = 6, darkLuma = 30, lightLuma = 215, bgLuma = 120)
        for (y in 0 until h) {
            for (x in 0 until w) {
                val base = moireFrame[y * w + x].toInt() and 0xFF
                val ripple = if ((x + y) % 2 == 0) 24 else -24
                moireFrame[y * w + x] = (base + ripple).coerceIn(0, 255).toByte()
            }
        }
        assertEquals(
            "OLED moiré interference failed",
            sampleCompactContactUri,
            SecureMediaAndNfcManager.decodeQrFromLumaBytes(moireFrame, w, h)
        )

        // 4. Out-of-focus Gaussian/box camera lens blur (radius 2 -> 5x5 kernel)!
        val sharpFrame = renderMatrixToYPlane(matrix, w, h, modulePx = 7, darkLuma = 20, lightLuma = 235, bgLuma = 128)
        val blurredFrame = ByteArray(w * h)
        for (y in 0 until h) {
            for (x in 0 until w) {
                var sum = 0
                var cnt = 0
                for (dy in -2..2) {
                    val ny = (y + dy).coerceIn(0, h - 1)
                    for (dx in -2..2) {
                        val nx = (x + dx).coerceIn(0, w - 1)
                        sum += sharpFrame[ny * w + nx].toInt() and 0xFF
                        cnt++
                    }
                }
                blurredFrame[y * w + x] = (sum / cnt).toByte()
            }
        }
        assertEquals(
            "defocused blurred lens failed",
            sampleCompactContactUri,
            SecureMediaAndNfcManager.decodeQrFromLumaBytes(blurredFrame, w, h)
        )

        // 5. Realistic physical 3D handheld camera tilt (f=1100px 28mm lens, 20° yaw + 8° pitch + 12° roll, bilinear sampling)!
        val baseFrame = renderMatrixToYPlane(matrix, w, h, modulePx = 6, darkLuma = 15, lightLuma = 240, bgLuma = 140)
        val tiltedFrame = ByteArray(w * h) { 140.toByte() }
        val cx = w / 2.0
        val cy = h / 2.0
        val cosR = kotlin.math.cos(Math.toRadians(12.0))
        val sinR = kotlin.math.sin(Math.toRadians(12.0))
        val cosYaw = kotlin.math.cos(Math.toRadians(20.0))
        val sinYaw = kotlin.math.sin(Math.toRadians(20.0))
        val sinPitch = kotlin.math.sin(Math.toRadians(8.0))
        val focalPx = 1100.0
        for (y in 0 until h) {
            for (x in 0 until w) {
                val rx = (x - cx) * cosR - (y - cy) * sinR
                val ry = (x - cx) * sinR + (y - cy) * cosR
                val denom = 1.0 + (rx * sinYaw + ry * sinPitch) / focalPx
                if (denom <= 0.3) continue
                val fx = cx + (rx / cosYaw) / denom
                val fy = cy + ry / denom
                val ix = fx.toInt()
                val iy = fy.toInt()
                if (ix in 0 until (w - 1) && iy in 0 until (h - 1)) {
                    val tx = fx - ix
                    val ty = fy - iy
                    val p00 = baseFrame[iy * w + ix].toInt() and 0xFF
                    val p10 = baseFrame[iy * w + ix + 1].toInt() and 0xFF
                    val p01 = baseFrame[(iy + 1) * w + ix].toInt() and 0xFF
                    val p11 = baseFrame[(iy + 1) * w + ix + 1].toInt() and 0xFF
                    val top = p00 * (1.0 - tx) + p10 * tx
                    val bot = p01 * (1.0 - tx) + p11 * tx
                    tiltedFrame[y * w + x] = (top * (1.0 - ty) + bot * ty).toInt().coerceIn(0, 255).toByte()
                }
            }
        }
        assertEquals(
            "3D perspective keystone tilt (20° yaw + 8° pitch + 12° roll) failed",
            sampleCompactContactUri,
            SecureMediaAndNfcManager.decodeQrFromLumaBytes(tiltedFrame, w, h)
        )

        // 6. Low-light high-ISO camera sensor noise (deterministic pseudo-random +/- 26 luma)!
        val noisyFrame = renderMatrixToYPlane(matrix, w, h, modulePx = 6, darkLuma = 45, lightLuma = 190, bgLuma = 110)
        var rng = 0x5EED1234L
        for (i in noisyFrame.indices) {
            rng = (rng * 1103515245L + 12345L) and 0x7FFFFFFFL
            val noise = ((rng % 53L) - 26L).toInt()
            val v = (noisyFrame[i].toInt() and 0xFF) + noise
            noisyFrame[i] = v.coerceIn(0, 255).toByte()
        }
        assertEquals(
            "low-light high-ISO sensor noise failed",
            sampleCompactContactUri,
            SecureMediaAndNfcManager.decodeQrFromLumaBytes(noisyFrame, w, h)
        )
    }

    @Test
    fun compactInviteFitsInTwoNfcHceChunks() {
        val bytes = sampleCompactContactUri.toByteArray(StandardCharsets.UTF_8)
        val chunks = (bytes.size + ShadowHcePairingService.CHUNK_BYTES - 1) / ShadowHcePairingService.CHUNK_BYTES
        assertTrue("compact invite must transfer in <= 2 NFC HCE APDUs (got $chunks)", chunks <= 2)
        assertNotNull(ShadowHcePairingService.SHADOW_AID)
        assertEquals(8, ShadowHcePairingService.SHADOW_AID.size)
    }
}
