package org.shadow.app.hardware

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import android.os.SystemClock
import org.shadow.app.security.VaultSessionManager
import java.nio.charset.StandardCharsets

/**
 * Android 10+ NFC Host Card Emulation (HCE) Service for Zero-MITM Tap-to-Pair (`SHADOW-Ω APEX` Phase 1).
 *
 * FORENSIC HARDENING:
 * - Strictly restricted to **unlocked foreground one-shot use**: refuses to respond if the vault is
 *   locked, the app is in the background, or the 90-second pairing window has expired!
 * - Automatically clears `activePairingUri` immediately after the final chunk is transmitted
 *   (one-shot use prevents silent drive-by NFC skimming!).
 */
class ShadowHcePairingService : HostApduService() {
    override fun processCommandApdu(commandApdu: ByteArray?, extras: Bundle?): ByteArray {
        if (!VaultSessionManager.isUnlocked() || !VaultSessionManager.isAppInForeground()) {
            clearPairingUri()
            return SW_NOT_FOUND
        }
        val uri = currentValidPairingUri() ?: return SW_NOT_FOUND
        val apdu = commandApdu ?: return SW_ERROR
        if (apdu.size >= 5 && apdu[0] == 0x00.toByte() && apdu[1] == 0xA4.toByte() && apdu[2] == 0x04.toByte()) {
            val lenBytes = uri.toByteArray(StandardCharsets.UTF_8).size
            val header = byteArrayOf(
                ((lenBytes shr 8) and 0xFF).toByte(),
                (lenBytes and 0xFF).toByte(),
            )
            return header + SW_OK
        }
        if (apdu.size >= 4 && apdu[0] == 0x80.toByte() && apdu[1] == 0xB0.toByte()) {
            val uriBytes = uri.toByteArray(StandardCharsets.UTF_8)
            val chunkIdx = apdu[2].toInt() and 0xFF
            val offset = chunkIdx * CHUNK_BYTES
            if (offset >= uriBytes.size) {
                clearPairingUri()
                return SW_OK
            }
            val end = (offset + CHUNK_BYTES).coerceAtMost(uriBytes.size)
            val chunk = uriBytes.copyOfRange(offset, end)
            if (end >= uriBytes.size) {
                // One-shot transmission complete: immediately clear active URI from RAM!
                clearPairingUri()
            }
            return chunk + SW_OK
        }
        return SW_ERROR
    }

    override fun onDeactivated(reason: Int) {
        if (!VaultSessionManager.isAppInForeground()) {
            clearPairingUri()
        }
    }

    companion object {
        val SHADOW_AID: ByteArray = byteArrayOf(
            0xF0.toByte(), 0x53, 0x48, 0x41, 0x44, 0x4F, 0x57, 0x01
        )
        const val CHUNK_BYTES = 200
        private const val PAIRING_TTL_MS = 90_000L
        private val SW_OK = byteArrayOf(0x90.toByte(), 0x00)
        private val SW_NOT_FOUND = byteArrayOf(0x6A.toByte(), 0x82.toByte())
        private val SW_ERROR = byteArrayOf(0x6F.toByte(), 0x00)

        @Volatile
        private var pairingExpiresAtMs: Long = 0L

        @Volatile
        var activePairingUri: String? = null
            set(value) {
                field = value
                pairingExpiresAtMs = if (value != null) {
                    SystemClock.elapsedRealtime() + PAIRING_TTL_MS
                } else {
                    0L
                }
            }

        fun currentValidPairingUri(): String? {
            val uri = activePairingUri ?: return null
            if (SystemClock.elapsedRealtime() > pairingExpiresAtMs) {
                clearPairingUri()
                return null
            }
            return uri
        }

        fun clearPairingUri() {
            activePairingUri = null
            pairingExpiresAtMs = 0L
        }
    }
}
