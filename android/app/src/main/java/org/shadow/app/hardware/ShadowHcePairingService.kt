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
 * - Strictly validates SELECT APDU (`CLA=00, INS=A4, P1=04, P2=00, Lc=SHADOW_AID.size, AID==SHADOW_AID`)
 *   and requires an active `aidSelected` session before serving READ chunks!
 * - Atomically snapshots UTF-8 payload bytes + expiration timestamp and zeroizes bytes on clear/completion!
 */
open class ShadowHcePairingService : HostApduService() {
    @Volatile
    private var aidSelected: Boolean = false

    override fun processCommandApdu(commandApdu: ByteArray?, extras: Bundle?): ByteArray {
        if (!VaultSessionManager.isUnlocked() || !VaultSessionManager.isAppInForeground()) {
            aidSelected = false
            clearPairingUri()
            return SW_NOT_FOUND
        }
        val snapshot = currentValidSnapshot() ?: run {
            aidSelected = false
            return SW_NOT_FOUND
        }
        val apdu = commandApdu ?: return SW_ERROR
        // Strict ISO-7816-4 SELECT by AID: 00 A4 04 00 <Lc> <SHADOW_AID> [Le]
        if (apdu.size >= 5 &&
            apdu[0] == 0x00.toByte() &&
            apdu[1] == 0xA4.toByte() &&
            apdu[2] == 0x04.toByte()
        ) {
            if (apdu[3] != 0x00.toByte()) {
                aidSelected = false
                return SW_NOT_FOUND
            }
            val lc = apdu[4].toInt() and 0xFF
            if (lc != SHADOW_AID.size || apdu.size < 5 + lc) {
                aidSelected = false
                return SW_NOT_FOUND
            }
            val requestedAid = apdu.copyOfRange(5, 5 + lc)
            if (!requestedAid.contentEquals(SHADOW_AID)) {
                aidSelected = false
                return SW_NOT_FOUND
            }
            val lenBytes = snapshot.utf8Bytes.size
            if (lenBytes <= 0 || lenBytes > 0xFFFF) {
                aidSelected = false
                return SW_ERROR
            }
            aidSelected = true
            val header = byteArrayOf(
                ((lenBytes shr 8) and 0xFF).toByte(),
                (lenBytes and 0xFF).toByte(),
            )
            return header + SW_OK
        }
        // Strict READ chunk: 80 B0 <chunkIdx> 00 [Le] (requires prior valid SELECT!)
        if (apdu.size >= 4 &&
            apdu[0] == 0x80.toByte() &&
            apdu[1] == 0xB0.toByte()
        ) {
            if (!aidSelected || apdu[3] != 0x00.toByte()) {
                return SW_NOT_FOUND
            }
            val uriBytes = snapshot.utf8Bytes
            val chunkIdx = apdu[2].toInt() and 0xFF
            val offset = chunkIdx * CHUNK_BYTES
            if (offset >= uriBytes.size) {
                aidSelected = false
                clearPairingUri()
                return SW_OK
            }
            val end = (offset + CHUNK_BYTES).coerceAtMost(uriBytes.size)
            val chunk = uriBytes.copyOfRange(offset, end)
            if (end >= uriBytes.size) {
                // One-shot transmission complete: immediately clear active URI & zeroize RAM!
                aidSelected = false
                clearPairingUri()
            }
            return chunk + SW_OK
        }
        return SW_ERROR
    }

    override fun onDeactivated(reason: Int) {
        aidSelected = false
        if (!VaultSessionManager.isAppInForeground()) {
            clearPairingUri()
        }
    }

    private class PairingSnapshot(
        val uri: String,
        val utf8Bytes: ByteArray,
        val expiresAtMs: Long,
    )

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
        private var activeSnapshot: PairingSnapshot? = null

        var activePairingUri: String?
            get() = currentValidSnapshot()?.uri
            set(value) {
                val prev = activeSnapshot
                activeSnapshot = if (!value.isNullOrBlank()) {
                    val bytes = value.toByteArray(StandardCharsets.UTF_8)
                    if (bytes.size <= 0xFFFF) {
                        PairingSnapshot(
                            uri = value,
                            utf8Bytes = bytes,
                            expiresAtMs = SystemClock.elapsedRealtime() + PAIRING_TTL_MS,
                        )
                    } else {
                        bytes.fill(0)
                        null
                    }
                } else {
                    null
                }
                prev?.utf8Bytes?.fill(0)
            }

        private fun currentValidSnapshot(): PairingSnapshot? {
            val snap = activeSnapshot ?: return null
            if (SystemClock.elapsedRealtime() > snap.expiresAtMs) {
                clearPairingUri()
                return null
            }
            return snap
        }

        fun currentValidPairingUri(): String? = currentValidSnapshot()?.uri

        fun clearPairingUri() {
            val prev = activeSnapshot
            activeSnapshot = null
            prev?.utf8Bytes?.fill(0)
        }
    }
}
