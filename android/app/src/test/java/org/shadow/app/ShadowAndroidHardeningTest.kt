package org.shadow.app

import android.content.pm.ApplicationInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.hardware.Fido2HardwareTransport
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.AppCamouflageManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.NotesCamouflageKey
import org.shadow.app.security.StealthStorageConfig
import org.shadow.app.ui.CurrentShadowLang
import org.shadow.app.ui.camouflage.replayCalculatorTokens
import org.shadow.app.ui.components.ZeroableCharBuffer

class ShadowAndroidHardeningTest {
    @Test
    fun accessibilityAllowlistRejectsSpoofedAndroidPrefixesAndUserInstalledPackages() {
        // Sideloaded spyware spoofing "android*" or "com.android.*" MUST be flagged!
        assertFalse(DeviceSecurityShield.isTrustedSystemAccessibilityService("android.evil.spyware", 0))
        assertFalse(DeviceSecurityShield.isTrustedSystemAccessibilityService("android.evil.spyware", ApplicationInfo.FLAG_SYSTEM))
        assertFalse(DeviceSecurityShield.isTrustedSystemAccessibilityService("com.android.fake", 0))
        assertFalse(DeviceSecurityShield.isTrustedSystemAccessibilityService("com.spy.logger", ApplicationInfo.FLAG_SYSTEM))

        // Only genuine system-image OS packages pass!
        assertTrue(DeviceSecurityShield.isTrustedSystemAccessibilityService("android", ApplicationInfo.FLAG_SYSTEM))
        assertTrue(DeviceSecurityShield.isTrustedSystemAccessibilityService("com.android.talkback", ApplicationInfo.FLAG_SYSTEM))
    }
    @Test
    fun zxingIso18004QrMatrixEncodesShadowInviteAndFountainUris() {
        val invite = "shadow://invite/v1/test-pqxdh-mlkem1024-hqc256-slhdsa-payload"
        val matrix = SecureMediaAndNfcManager.renderOpticalCodeMatrix(invite)
        assertTrue("QR code matrix must be >= 21x21 (ISO-18004 v1 minimum)", matrix.size >= 21)
        assertEquals(matrix.size, matrix[0].size)

        val fountain = "shadow-qr://v1/deadbeef01020304/12/40/AAECAwQFBgcICQoLDA0ODw=="
        val fMatrix = SecureMediaAndNfcManager.renderOpticalCodeMatrix(fountain)
        assertTrue("Fountain-QR matrix must be >= 21x21", fMatrix.size >= 21)
    }

    @Test
    fun qrDecoderRespectsRowStrideAndRejectsTruncatedBuffers() {
        assertNull(SecureMediaAndNfcManager.decodeQrFromLumaBytes(ByteArray(10), 16, 16, rowStride = 32))
        assertNull(SecureMediaAndNfcManager.decodeQrFromLumaBytes(ByteArray(0), 0, 0, rowStride = 0))
    }

    @Test
    fun bridgeFailsClosedAndReportsHonestZeroHopsWhenNativeLibraryNotLoadedOnJvm() {
        val hud = ShadowCoreBridge.fetchNetworkHud()
        assertFalse(hud.nativeConnected)
        assertEquals(0, hud.realMixnetHops)
        val resp = ShadowCoreBridge.dispatchRaw(org.json.JSONObject().put("cmd", "network_hud"))
        assertEquals("error", resp.optString("status"))
        assertEquals("NATIVE_UNAVAILABLE", resp.optString("code"))
        val lockedWipe = ShadowCoreBridge.triggerLockedPanicWipe("/tmp/none")
        assertEquals("NATIVE_UNAVAILABLE", lockedWipe.optString("code"))
    }

    @Test
    fun camouflageModesDefineAllThreeAliases() {
        assertEquals(3, CamouflageMode.entries.size)
        val prev = CurrentShadowLang
        try {
            CurrentShadowLang = "tr"
            assertEquals(if (BuildConfig.IS_CHAMELEON) "Kasa" else "Piristu", CamouflageMode.SHADOW.label)
            assertEquals("Hesap Makinesi", CamouflageMode.CALCULATOR.label)
            assertEquals("Notlar", CamouflageMode.NOTES.label)

            CurrentShadowLang = "en"
            assertEquals(if (BuildConfig.IS_CHAMELEON) "Vault" else "Piristu", CamouflageMode.SHADOW.label)
            assertEquals("Calculator", CamouflageMode.CALCULATOR.label)
            assertEquals("Notes", CamouflageMode.NOTES.label)
        } finally {
            CurrentShadowLang = prev
        }
    }

    @Test
    fun camouflageCalculatorMatchesSingleAndMultiStepSequencesExact() {
        // Exact single-step match
        assertTrue(AppCamouflageManager.matchesCalcSequencePure("48*12=", "48*12=", "48*12="))
        // Exact multi-step chained operation match (even after an earlier innocent calculation!)
        assertTrue(AppCamouflageManager.matchesCalcSequencePure("25+15=*2=", "40*2=", "9+1=25+15=*2="))
        // Wrong operator or wrong operand MUST NOT match
        assertFalse(AppCamouflageManager.matchesCalcSequencePure("25+15=*2=", "40*3=", "25+15=*3="))
        assertFalse(AppCamouflageManager.matchesCalcSequencePure("25+15=*2=", "25+15=", "25+15="))
        assertFalse(AppCamouflageManager.matchesCalcSequencePure("48*12=", "48+12=", "48+12="))
        // Too-short trigger fails closed
        assertFalse(AppCamouflageManager.matchesCalcSequencePure("1+=", "1+=", "1+="))
    }

    @Test
    fun camouflageNotesMatchesExactTitleAndBodyAndRejectsPartialMatch() {
        val encoded = AppCamouflageManager.encodeNotesKey("Saha Raporu", "Kuzey 42 Hazır")
        val parsed = AppCamouflageManager.parseNotesKey(encoded)
        assertEquals(NotesCamouflageKey("Saha Raporu", "Kuzey 42 Hazır"), parsed)

        // Exact Title AND Body match (leading/trailing whitespace trimmed cleanly)
        assertTrue(AppCamouflageManager.matchesNotesTriggerPure(encoded, "Saha Raporu", "Kuzey 42 Hazır"))
        assertTrue(AppCamouflageManager.matchesNotesTriggerPure(encoded, "  Saha Raporu  ", " Kuzey 42 Hazır "))

        // Matching Title with wrong Body -> MUST reject
        assertFalse(AppCamouflageManager.matchesNotesTriggerPure(encoded, "Saha Raporu", "Kuzey 99"))
        // Wrong Title with matching Body -> MUST reject
        assertFalse(AppCamouflageManager.matchesNotesTriggerPure(encoded, "Yanlış Başlık", "Kuzey 42 Hazır"))
        // Case sensitivity -> MUST reject mismatched case
        assertFalse(AppCamouflageManager.matchesNotesTriggerPure(encoded, "saha raporu", "Kuzey 42 Hazır"))

        // Backward-compatible legacy single-phrase vault backup still works
        assertNull(AppCamouflageManager.parseNotesKey("#shadow-open"))
        assertTrue(AppCamouflageManager.matchesNotesTriggerPure("#shadow-open", "Anything", "#shadow-open"))
        assertFalse(AppCamouflageManager.matchesNotesTriggerPure("#shadow-open", "Anything", "wrong"))

        // Multi-line + quotes + Turkish UTF-8 roundtrip & exact match
        val complexEncoded = AppCamouflageManager.encodeNotesKey("Şifre \"Özel\" Günlüğü", "Satır 1: ğüşıöç\nSatır 2: İŞĞÜÖÇ")
        val complexParsed = AppCamouflageManager.parseNotesKey(complexEncoded)
        assertEquals(NotesCamouflageKey("Şifre \"Özel\" Günlüğü", "Satır 1: ğüşıöç\nSatır 2: İŞĞÜÖÇ"), complexParsed)
        assertTrue(
            AppCamouflageManager.matchesNotesTriggerPure(
                complexEncoded,
                "Şifre \"Özel\" Günlüğü",
                "Satır 1: ğüşıöç\nSatır 2: İŞĞÜÖÇ",
            )
        )
        assertFalse(
            AppCamouflageManager.matchesNotesTriggerPure(
                complexEncoded,
                "Şifre \"Özel\" Günlüğü",
                "Satır 1: ğüşıöç",
            )
        )
    }

    @Test
    fun calculatorTokenReplayHandlesMultiStepUndoAndUnarySignCleanly() {
        // User types 25+15=*3 then hits Undo (dropping "3") and replaces with "2" "="
        val beforeUndo = listOf("2", "5", "+", "1", "5", "=", "*", "3")
        val afterUndo = beforeUndo.dropLast(1)
        val midState = replayCalculatorTokens(afterUndo, errorText = "Error")
        assertEquals("40*", midState.display)
        assertEquals("40*", midState.rawSequence)
        assertEquals("25+15 =", midState.lastExpression)
        assertFalse(midState.justEvaluated)

        val finalTokens = afterUndo + listOf("2", "=")
        val finalState = replayCalculatorTokens(finalTokens, errorText = "Error")
        assertEquals("80", finalState.display)
        assertEquals("40*2 =", finalState.lastExpression)
        assertTrue(finalState.justEvaluated)
        assertTrue(
            AppCamouflageManager.matchesCalcSequencePure(
                "25+15=*2=",
                "40*2=",
                finalTokens.joinToString(""),
            )
        )

        // Atomic "+/-" token undo cleanly reverts sign without corrupting history
        val negTokens = listOf("5", "+/-")
        assertEquals("-5", replayCalculatorTokens(negTokens).display)
        assertEquals("5", replayCalculatorTokens(negTokens.dropLast(1)).display)
    }

    @Test
    fun fido2Iso7816ChainingAndCtapHidPacketizationMatchSpec() {
        val payload = ByteArray(512) { (it and 0xFF).toByte() }
        val apdus = Fido2HardwareTransport.buildIso7816ChainedApdus(payload, maxChunk = 240)
        assertEquals(3, apdus.size)
        // First two chunks use chained CLA=0x90, final chunk uses CLA=0x80 with Le=0x00
        assertEquals(0x90.toByte(), apdus[0][0])
        assertEquals(0x90.toByte(), apdus[1][0])
        assertEquals(0x80.toByte(), apdus[2][0])
        assertEquals(240, apdus[0][4].toInt() and 0xFF)
        assertEquals(240, apdus[1][4].toInt() and 0xFF)
        assertEquals(32, apdus[2][4].toInt() and 0xFF)
        assertEquals(5 + 32 + 1, apdus[2].size)

        val cid = byteArrayOf(0x01, 0x02, 0x03, 0x04)
        val hidPkts = Fido2HardwareTransport.encodeCtapHidPackets(cid, 0x90.toByte(), payload)
        // Init packet carries 57 bytes; remaining 455 bytes take ceil(455/59)=8 continuation packets => 9 total
        assertEquals(9, hidPkts.size)
        for (p in hidPkts) {
            assertEquals(64, p.size)
            assertEquals(0x01.toByte(), p[0])
            assertEquals(0x04.toByte(), p[3])
        }
        assertEquals(0x90.toByte(), hidPkts[0][4])
        assertEquals(0x02.toByte(), hidPkts[0][5]) // 512 >> 8
        assertEquals(0x00.toByte(), hidPkts[0][6]) // 512 & 0xFF
        assertEquals(0.toByte(), hidPkts[1][4]) // seq 0
        assertEquals(7.toByte(), hidPkts[8][4]) // seq 7
    }

    @Test
    fun zeroableCharBufferAndStealthStorageSchemesWorkDeterministically() {
        val buf = ZeroableCharBuffer(32)
        buf.appendChars("alpha-beta-gamma".toCharArray())
        assertEquals(16, buf.length)
        assertEquals("••••••••••••••••", buf.peekMasked(reveal = false))
        assertEquals("alpha-beta-gamma", buf.peekMasked(reveal = true))
        buf.backspace()
        assertEquals(15, buf.length)
        buf.clear()
        assertEquals(0, buf.length)
        assertEquals("", buf.peekMasked(reveal = true))

        // Verify XOR-0x5A runtime scheme reconstruction matches exact protocol prefixes across ALL flavors!
        assertEquals("piristu://i/", StealthStorageConfig.primaryInviteCompactPrefix)
        assertEquals("shadow://i/", StealthStorageConfig.legacyInviteCompactPrefix)
        assertEquals("piristu-qr://", StealthStorageConfig.primaryQrPrefix)
        assertEquals("shadow-qr://", StealthStorageConfig.legacyQrPrefix)
        assertEquals("shadow-qr://v1/abc", StealthStorageConfig.normalizeQrDropletUri("piristu-qr://v1/abc"))
        assertTrue(StealthStorageConfig.isQrPartFrame("piristu-qr-part://1/2/xyz"))
        assertTrue(StealthStorageConfig.isQrPartFrame("shadow-qr-part://1/2/xyz"))

        // R8-safe CamouflageMode.fromCode works without reflection/valueOf & falls back safely
        assertEquals(CamouflageMode.SHADOW, CamouflageMode.fromCode("SHADOW"))
        assertEquals(CamouflageMode.CALCULATOR, CamouflageMode.fromCode("calculator"))
        assertEquals(CamouflageMode.NOTES, CamouflageMode.fromCode("NOTES"))
        assertEquals(CamouflageMode.SHADOW, CamouflageMode.fromCode("INVALID"))
    }
}
