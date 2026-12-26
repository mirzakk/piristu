package org.shadow.app

import android.content.pm.ApplicationInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.CamouflageMode
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.ui.CurrentShadowLang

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
            assertEquals("Piristu", CamouflageMode.SHADOW.label)
            assertEquals("Hesap Makinesi", CamouflageMode.CALCULATOR.label)
            assertEquals("Notlar", CamouflageMode.NOTES.label)

            CurrentShadowLang = "en"
            assertEquals("Piristu", CamouflageMode.SHADOW.label)
            assertEquals("Calculator", CamouflageMode.CALCULATOR.label)
            assertEquals("Notes", CamouflageMode.NOTES.label)
        } finally {
            CurrentShadowLang = prev
        }
    }
}
