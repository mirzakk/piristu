package org.shadow.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.shadow.app.hardware.OfflineDtnMeshManager
import org.shadow.app.hardware.RNodeLoraTransport
import org.shadow.app.service.AdaptiveTrafficPolicy
import org.shadow.app.service.IsolatedCdrService
import org.shadow.app.service.TrafficBudgetTier

class Faz3AndFaz4UnitTest {

    @Test
    fun adaptive_traffic_policy_computes_3_honest_battery_tiers() {
        val wifi = AdaptiveTrafficPolicy.classify(
            isCharging = false,
            isPowerSave = false,
            isMetered = false,
            lockedSpooler = false,
        )
        assertEquals(TrafficBudgetTier.WIFI_OR_CHARGING, wifi.tier)
        assertEquals(6, wifi.coverIntervalSecs)
        assertEquals(2_500L, wifi.pollIntervalMs)

        val cell = AdaptiveTrafficPolicy.classify(
            isCharging = false,
            isPowerSave = false,
            isMetered = true,
            lockedSpooler = false,
        )
        assertEquals(TrafficBudgetTier.BATTERY_CELLULAR, cell.tier)
        assertEquals(18, cell.coverIntervalSecs)
        assertEquals(6_000L, cell.pollIntervalMs)

        val saver = AdaptiveTrafficPolicy.classify(
            isCharging = false,
            isPowerSave = true,
            isMetered = false,
            lockedSpooler = false,
        )
        assertEquals(TrafficBudgetTier.POWER_SAVER_OR_LOCKED, saver.tier)
        assertEquals(45, saver.coverIntervalSecs)
        assertEquals(25_000L, saver.pollIntervalMs)

        val locked = AdaptiveTrafficPolicy.classify(
            isCharging = true,
            isPowerSave = false,
            isMetered = false,
            lockedSpooler = true,
        )
        assertEquals(TrafficBudgetTier.POWER_SAVER_OR_LOCKED, locked.tier)
    }

    @Test
    fun dtn_uniform_rotating_tag_hides_sdtn_header_and_tolerates_1h_skew() {
        val payload = "encrypted-4096b-bundle-sample".toByteArray(Charsets.UTF_8)
        val key = ByteArray(32) { (it + 7).toByte() }
        val t0 = 1_800_000_000L

        val frame = OfflineDtnMeshManager.frameUniformBundle(payload, nowUnixSecs = t0, key = key)
        assertNotNull(frame)
        assertEquals(4352, frame!!.size)
        // Must NEVER start with static plaintext "SDTN"!
        assertFalse(
            frame[0] == 'S'.code.toByte() &&
                frame[1] == 'D'.code.toByte() &&
                frame[2] == 'T'.code.toByte() &&
                frame[3] == 'N'.code.toByte()
        )

        // Exact hour & ±1 hour clock skew verify cleanly
        assertArrayEquals(payload, OfflineDtnMeshManager.unframeUniformBundle(frame, t0, key))
        assertArrayEquals(payload, OfflineDtnMeshManager.unframeUniformBundle(frame, t0 + 3600L, key))
        assertArrayEquals(payload, OfflineDtnMeshManager.unframeUniformBundle(frame, t0 - 3600L, key))
        // ±3 hours rejected (hourly rotating tag!)
        assertNull(OfflineDtnMeshManager.unframeUniformBundle(frame, t0 + 3L * 3600L, key))
        // Wrong key rejected
        val wrongKey = ByteArray(32) { 0x55 }
        assertNull(OfflineDtnMeshManager.unframeUniformBundle(frame, t0, wrongKey))
        // Single flipped byte rejected
        val tampered = frame.copyOf()
        tampered[20] = (tampered[20].toInt() xor 0x01).toByte()
        assertNull(OfflineDtnMeshManager.unframeUniformBundle(tampered, t0, key))
    }

    @Test
    fun rnode_kiss_config_stream_wraps_rf_commands_in_fend() {
        val kiss = RNodeLoraTransport.buildRNodeConfigKiss(
            freqHz = 868_100_000L,
            bandwidthHz = 125_000,
            spreadingFactor = 8,
            codingRate = 5,
            txPowerDbm = 14,
        )
        assertTrue(kiss.isNotEmpty())
        assertEquals(0xC0.toByte(), kiss.first())
        assertEquals(0xC0.toByte(), kiss.last())
        // 6 commands => at least 12 FEND delimiters
        val fendCount = kiss.count { it == 0xC0.toByte() }
        assertTrue("expected >= 12 FEND bytes, got $fendCount", fendCount >= 12)
    }

    @Test
    fun isolated_cdr_predecode_detector_identifies_heic_avif_and_offset_pdf_by_magic() {
        val heic = byteArrayOf(0, 0, 0, 24, 'f'.code.toByte(), 't'.code.toByte(), 'y'.code.toByte(), 'p'.code.toByte(), 'h'.code.toByte(), 'e'.code.toByte(), 'i'.code.toByte(), 'c'.code.toByte())
        assertEquals(IsolatedCdrService.PREDECODE_HEIF_AVIF, IsolatedCdrService.detectPredecodeKind(heic))

        val avif = byteArrayOf(0, 0, 0, 24, 'f'.code.toByte(), 't'.code.toByte(), 'y'.code.toByte(), 'p'.code.toByte(), 'a'.code.toByte(), 'v'.code.toByte(), 'i'.code.toByte(), 'f'.code.toByte())
        assertEquals(IsolatedCdrService.PREDECODE_HEIF_AVIF, IsolatedCdrService.detectPredecodeKind(avif))

        val offsetPdf = ByteArray(128) { 0x20 } + "%PDF-1.7\n".toByteArray(Charsets.US_ASCII)
        assertEquals(IsolatedCdrService.PREDECODE_PDF, IsolatedCdrService.detectPredecodeKind(offsetPdf))

        val png = byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0)
        assertEquals(IsolatedCdrService.PREDECODE_NONE, IsolatedCdrService.detectPredecodeKind(png))
    }

    @Test
    fun parse_cluster_manifest_supports_both_object_arrays_and_pipe_lines() {
        val structured = """
            {
              "boxes": [{"addr": "10.0.2.2:9101", "pub": "QUFBQQ==", "pow_bits": 6}],
              "mixnodes": [{"id": "mix-1", "addr": "10.0.2.2:9201", "pub": "QkJCQg==", "asn": 64512, "org": "OrgA", "iso": "ch"}],
              "delegate": {"addr": "10.0.2.2:9301", "pub": "Q0NDQw=="},
              "dpi_mode": "reality"
            }
        """.trimIndent()
        val p1 = org.shadow.app.bridge.ShadowCoreBridge.parseClusterManifestJson(structured)
        assertEquals(1, p1.boxes.size)
        assertEquals("10.0.2.2:9101", p1.boxes[0].addr)
        assertEquals(6, p1.boxes[0].powBits)
        assertEquals(1, p1.mixnodes.size)
        assertEquals("CH", p1.mixnodes[0].jurisdictionIso2)
        assertEquals("10.0.2.2:9301", p1.delegateAddr)
        assertEquals("reality", p1.dpiMode)

        val lines = """
            {
              "box_lines": "10.0.2.2:9101|QUFBQQ==|4\n10.0.2.2:9102|QkJCQg==|8",
              "mixnode_lines": "mix-1|10.0.2.2:9201|Q0NDQw==|64513|OrgB|is"
            }
        """.trimIndent()
        val p2 = org.shadow.app.bridge.ShadowCoreBridge.parseClusterManifestJson(lines)
        assertEquals(2, p2.boxes.size)
        assertEquals(8, p2.boxes[1].powBits)
        assertEquals(1, p2.mixnodes.size)
        assertEquals("IS", p2.mixnodes[0].jurisdictionIso2)
        assertEquals("amnezia", p2.dpiMode)
    }
}
