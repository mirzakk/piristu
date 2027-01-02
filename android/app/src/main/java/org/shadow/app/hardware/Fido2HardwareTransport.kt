package org.shadow.app.hardware

import android.content.Context
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.util.Base64
import androidx.core.content.edit
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.runBestEffort
import org.shadow.app.security.StealthStorageConfig
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Arrays

/**
 * Non-secret FIDO2 credential descriptor persisted locally so a physical YubiKey / Nitrokey / SoloKey
 * can deterministically re-derive the identical 256-bit `hmac-secret` vault factor on every unlock.
 */
data class StoredFido2Credential(
    val rpId: String,
    val credentialIdB64: String,
    val saltB64: String,
    val aaguidB64: String,
)

sealed class Fido2ExchangeOutcome {
    data class Enrolled(
        val record: StoredFido2Credential,
        val secret32: ByteArray,
    ) : Fido2ExchangeOutcome()

    data class Unlocked(
        val secret32: ByteArray,
    ) : Fido2ExchangeOutcome()

    data class Failure(
        val message: String,
    ) : Fido2ExchangeOutcome()
}

/**
 * Zero-GMS Hardware FIDO2 CTAP 2.0 / 2.1 Transport Driver for **ALL Android 9–16 (API 28–36)**:
 * - **NFC (`IsoDep`):** Selects FIDO AID `A0000006472F0001`, sends ISO 7816-4 chained APDUs
 *   (`CLA=0x80/0x90, INS=0x10`) and handles `0x61 XX` continuation (`GET RESPONSE`) packets.
 * - **USB-C OTG (`UsbManager` CTAPHID):** Claims the FIDO HID interface, runs `CTAPHID_INIT (0x86)`,
 *   exchanges 64-byte framed `CTAPHID_CBOR (0x90)` + `CTAPHID_KEEPALIVE (0xBB)` packets.
 * - All CBOR, ECDH-P256, AES-256-CBC, and HMAC-SHA256 logic runs strictly inside `#![forbid(unsafe_code)]`
 *   Rust (`crates/shadow-ctap2`) via `ShadowCoreBridge.ctap2*`.
 */
object Fido2HardwareTransport {
    // Official FIDO Alliance CTAP2 / U2F AID: A0 00 00 06 47 2F 00 01
    private val FIDO_AID = byteArrayOf(
        0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01
    )
    private val SELECT_FIDO_APDU = byteArrayOf(
        0x00, 0xA4.toByte(), 0x04, 0x00, FIDO_AID.size.toByte(),
        *FIDO_AID,
        0x00,
    )

    private const val CTAPHID_INIT: Byte = (0x80 or 0x06).toByte()
    private const val CTAPHID_CBOR: Byte = (0x80 or 0x10).toByte()
    private const val CTAPHID_KEEPALIVE: Byte = (0x80 or 0x3B).toByte()
    private const val CTAPHID_ERROR: Byte = (0x80 or 0x3F).toByte()
    private const val HID_PACKET_SIZE = 64

    private const val KEY_RP_ID = "rp_id"
    private const val KEY_CRED_ID = "cred_id"
    private const val KEY_SALT = "salt"
    private const val KEY_AAGUID = "aaguid"

    /**
     * When a FIDO2 Enroll/Unlock modal is open, setting this volatile callback routes any tapped
     * physical NFC security key (`Tag` / `IsoDep`) straight to CTAP2 instead of HCE/NDEF pairing!
     */
    @Volatile
    var activeNfcTagCallback: ((Tag) -> Unit)? = null

    fun loadStoredCredential(context: Context): StoredFido2Credential? {
        val prefs = context.getSharedPreferences(StealthStorageConfig.fido2PrefsName, Context.MODE_PRIVATE)
        val rp = prefs.getString(KEY_RP_ID, null)?.takeIf { it.isNotBlank() } ?: return null
        val cid = prefs.getString(KEY_CRED_ID, null)?.takeIf { it.isNotBlank() } ?: return null
        val salt = prefs.getString(KEY_SALT, null)?.takeIf { it.isNotBlank() } ?: return null
        val aaguid = prefs.getString(KEY_AAGUID, "") ?: ""
        return StoredFido2Credential(rp, cid, salt, aaguid)
    }

    fun saveStoredCredential(context: Context, rec: StoredFido2Credential) {
        context.getSharedPreferences(StealthStorageConfig.fido2PrefsName, Context.MODE_PRIVATE).edit {
            putString(KEY_RP_ID, rec.rpId)
            putString(KEY_CRED_ID, rec.credentialIdB64)
            putString(KEY_SALT, rec.saltB64)
            putString(KEY_AAGUID, rec.aaguidB64)
        }
    }

    fun clearStoredCredential(context: Context) {
        context.getSharedPreferences(StealthStorageConfig.fido2PrefsName, Context.MODE_PRIVATE).edit {
            clear()
        }
    }

    /** Wrap a raw CTAP2 CBOR command into ISO 7816-4 short chained APDUs (works on all NFC chips!). */
    internal fun buildIso7816ChainedApdus(ctap2Cmd: ByteArray, maxChunk: Int = 240): List<ByteArray> {
        if (ctap2Cmd.isEmpty()) return emptyList()
        val apdus = ArrayList<ByteArray>()
        var offset = 0
        while (offset < ctap2Cmd.size) {
            val remaining = ctap2Cmd.size - offset
            val len = remaining.coerceAtMost(maxChunk)
            val isLast = (offset + len) == ctap2Cmd.size
            val cla: Byte = if (isLast) 0x80.toByte() else 0x90.toByte()
            val apdu = ByteArray(5 + len + if (isLast) 1 else 0)
            apdu[0] = cla
            apdu[1] = 0x10 // CTAP2 NFC_CTAP_MSG
            apdu[2] = 0x00
            apdu[3] = 0x00
            apdu[4] = len.toByte()
            System.arraycopy(ctap2Cmd, offset, apdu, 5, len)
            if (isLast) apdu[5 + len] = 0x00 // Le = 256
            apdus.add(apdu)
            offset += len
        }
        return apdus
    }

    /** Transceive a complete CTAP2 CBOR frame over Android NFC `IsoDep` (with `0x61 XX` continuation!). */
    private fun transceiveNfcCtap2(isoDep: IsoDep, ctap2Cmd: ByteArray): ByteArray {
        val apdus = buildIso7816ChainedApdus(ctap2Cmd)
        var resp = ByteArray(0)
        for (apdu in apdus) {
            resp = isoDep.transceive(apdu)
            if (resp.size < 2) throw IllegalStateException("Short NFC APDU response")
        }
        val acc = ByteArrayOutputStream()
        while (true) {
            if (resp.size < 2) throw IllegalStateException("Malformed NFC APDU response")
            val sw1 = resp[resp.size - 2].toInt() and 0xFF
            val sw2 = resp[resp.size - 1].toInt() and 0xFF
            if (resp.size > 2) {
                acc.write(resp, 0, resp.size - 2)
            }
            when (sw1) {
                0x90 -> {
                    if (sw2 == 0x00) return acc.toByteArray()
                    throw IllegalStateException("NFC APDU status ${sw1.toString(16)} ${sw2.toString(16)}")
                }
                0x61 -> {
                    val getMore = byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, sw2.toByte())
                    resp = isoDep.transceive(getMore)
                }
                else -> throw IllegalStateException("NFC CTAP2 APDU error SW=${sw1.toString(16)}${sw2.toString(16)}")
            }
        }
    }

    /** Find the first connected USB-C FIDO HID security key (`USB_CLASS_HID` with IN+OUT interrupt endpoints). */
    fun findConnectedUsbFidoDevice(context: Context): UsbDevice? {
        val mgr = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return null
        for (dev in mgr.deviceList.values) {
            if (findFidoHidInterface(dev) != null) return dev
        }
        return null
    }

    private fun findFidoHidInterface(device: UsbDevice): Triple<UsbInterface, UsbEndpoint, UsbEndpoint>? {
        for (i in 0 until device.interfaceCount) {
            val intf = device.getInterface(i)
            if (intf.interfaceClass != UsbConstants.USB_CLASS_HID) continue
            var epIn: UsbEndpoint? = null
            var epOut: UsbEndpoint? = null
            for (e in 0 until intf.endpointCount) {
                val ep = intf.getEndpoint(e)
                if (ep.type == UsbConstants.USB_ENDPOINT_XFER_INT) {
                    if (ep.direction == UsbConstants.USB_DIR_IN) epIn = ep
                    else if (ep.direction == UsbConstants.USB_DIR_OUT) epOut = ep
                }
            }
            if (epIn != null && epOut != null) {
                return Triple(intf, epIn, epOut)
            }
        }
        return null
    }

    /** Build 64-byte CTAPHID packets for a channel ID, command byte, and arbitrary payload. */
    internal fun encodeCtapHidPackets(cid: ByteArray, cmd: Byte, payload: ByteArray): List<ByteArray> {
        val packets = ArrayList<ByteArray>()
        val initPkt = ByteArray(HID_PACKET_SIZE)
        System.arraycopy(cid, 0, initPkt, 0, 4)
        initPkt[4] = cmd
        initPkt[5] = ((payload.size ushr 8) and 0xFF).toByte()
        initPkt[6] = (payload.size and 0xFF).toByte()
        val firstChunk = payload.size.coerceAtMost(HID_PACKET_SIZE - 7)
        System.arraycopy(payload, 0, initPkt, 7, firstChunk)
        packets.add(initPkt)

        var offset = firstChunk
        var seq = 0
        while (offset < payload.size) {
            val contPkt = ByteArray(HID_PACKET_SIZE)
            System.arraycopy(cid, 0, contPkt, 0, 4)
            contPkt[4] = (seq and 0x7F).toByte()
            val len = (payload.size - offset).coerceAtMost(HID_PACKET_SIZE - 5)
            System.arraycopy(payload, offset, contPkt, 5, len)
            packets.add(contPkt)
            offset += len
            seq++
        }
        return packets
    }

    private fun readCtapHidResponse(
        conn: UsbDeviceConnection,
        epIn: UsbEndpoint,
        expectedCid: ByteArray,
        timeoutMs: Int = 25_000,
    ): Pair<Byte, ByteArray> {
        val deadline = System.currentTimeMillis() + timeoutMs
        val buf = ByteArray(HID_PACKET_SIZE)
        while (System.currentTimeMillis() < deadline) {
            val n = conn.bulkTransfer(epIn, buf, buf.size, 1500)
            if (n < 7) continue
            if (buf[0] != expectedCid[0] || buf[1] != expectedCid[1] || buf[2] != expectedCid[2] || buf[3] != expectedCid[3]) {
                continue
            }
            val cmd = buf[4]
            if (cmd == CTAPHID_KEEPALIVE) {
                // Token waiting for physical user presence touch — keep listening!
                continue
            }
            val totalLen = ((buf[5].toInt() and 0xFF) shl 8) or (buf[6].toInt() and 0xFF)
            val out = ByteArrayOutputStream(totalLen)
            val firstCopy = totalLen.coerceAtMost(HID_PACKET_SIZE - 7)
            out.write(buf, 7, firstCopy)
            var nextSeq = 0
            while (out.size() < totalLen && System.currentTimeMillis() < deadline) {
                val m = conn.bulkTransfer(epIn, buf, buf.size, 1500)
                if (m < 5) continue
                if (buf[0] != expectedCid[0] || buf[1] != expectedCid[1] || buf[2] != expectedCid[2] || buf[3] != expectedCid[3]) {
                    continue
                }
                val seqByte = buf[4].toInt() and 0x7F
                if (seqByte != nextSeq) continue
                val need = (totalLen - out.size()).coerceAtMost(HID_PACKET_SIZE - 5)
                out.write(buf, 5, need)
                nextSeq++
            }
            return cmd to out.toByteArray()
        }
        throw IllegalStateException("USB FIDO2 security key timed out waiting for response/touch")
    }

    private fun transceiveUsbCtap2(
        conn: UsbDeviceConnection,
        epIn: UsbEndpoint,
        epOut: UsbEndpoint,
        cid: ByteArray,
        ctap2Cmd: ByteArray,
    ): ByteArray {
        val pkts = encodeCtapHidPackets(cid, CTAPHID_CBOR, ctap2Cmd)
        for (p in pkts) {
            val sent = conn.bulkTransfer(epOut, p, p.size, 3000)
            if (sent < 0) throw IllegalStateException("USB CTAPHID_CBOR write failed")
        }
        val (respCmd, payload) = readCtapHidResponse(conn, epIn, cid)
        if (respCmd == CTAPHID_ERROR) {
            throw IllegalStateException("USB CTAPHID error code=${payload.firstOrNull()?.toInt()?.and(0xFF)}")
        }
        return payload
    }

    /** Run full Rust `shadow-ctap2` session loop over any raw CTAP2 byte transceive callback! */
    private fun driveRustCtap2Loop(
        firstCmdResp: org.json.JSONObject,
        transceive: (ByteArray) -> ByteArray,
    ): Fido2ExchangeOutcome {
        try {
            if (firstCmdResp.optString("status") != "ok") {
                return Fido2ExchangeOutcome.Failure(firstCmdResp.optString("message", "CTAP2 init failed"))
            }
            var nextCmdB64 = firstCmdResp.optJSONObject("data")?.optString("cmd_b64").orEmpty()
            var steps = 0
            while (nextCmdB64.isNotEmpty() && steps < 10) {
                steps++
                val cmdBytes = Base64.decode(nextCmdB64, Base64.NO_WRAP)
                val rawResp = transceive(cmdBytes)
                val stepJson = ShadowCoreBridge.ctap2Step(rawResp)
                if (stepJson.optString("status") != "ok") {
                    ShadowCoreBridge.ctap2Abort()
                    return Fido2ExchangeOutcome.Failure(stepJson.optString("message", "FIDO2 key rejected request"))
                }
                val data = stepJson.optJSONObject("data")
                    ?: return Fido2ExchangeOutcome.Failure("Missing CTAP2 step payload")
                if (data.optBoolean("done", false)) {
                    val secretB64 = data.optString("secret_b64", "")
                    val secret = Base64.decode(secretB64, Base64.NO_WRAP)
                    if (secret.size != 32) {
                        Arrays.fill(secret, 0.toByte())
                        return Fido2ExchangeOutcome.Failure("Invalid FIDO2 hmac-secret length")
                    }
                    return if (data.optString("mode") == "enroll") {
                        val r = data.optJSONObject("record")
                            ?: return Fido2ExchangeOutcome.Failure("Missing FIDO2 credential record")
                        Fido2ExchangeOutcome.Enrolled(
                            record = StoredFido2Credential(
                                rpId = r.optString("rp_id", StealthStorageConfig.fido2RpId()),
                                credentialIdB64 = r.optString("credential_id_b64", ""),
                                saltB64 = r.optString("salt_b64", ""),
                                aaguidB64 = r.optString("aaguid_b64", ""),
                            ),
                            secret32 = secret,
                        )
                    } else {
                        Fido2ExchangeOutcome.Unlocked(secret32 = secret)
                    }
                }
                nextCmdB64 = data.optString("cmd_b64", "")
            }
            ShadowCoreBridge.ctap2Abort()
            return Fido2ExchangeOutcome.Failure("CTAP2 session exceeded step budget")
        } catch (ex: Throwable) {
            ShadowCoreBridge.ctap2Abort()
            return Fido2ExchangeOutcome.Failure(ex.message ?: "FIDO2 hardware communication error")
        }
    }

    /** Enroll or unlock over a tapped NFC `Tag` (`IsoDep`) with ZERO Google Play Services! */
    fun exchangeOverNfcTag(
        tag: Tag,
        enrollMode: Boolean,
        storedRecord: StoredFido2Credential?,
        fidoPin: String?,
    ): Fido2ExchangeOutcome {
        val isoDep = IsoDep.get(tag)
            ?: return Fido2ExchangeOutcome.Failure("Tapped NFC tag does not support ISO-DEP (CTAP2)")
        return try {
            isoDep.connect()
            isoDep.timeout = 8_000
            val sel = isoDep.transceive(SELECT_FIDO_APDU)
            if (sel.size < 2 || sel[sel.size - 2] != 0x90.toByte() || sel[sel.size - 1] != 0x00.toByte()) {
                return Fido2ExchangeOutcome.Failure("NFC tag is not a FIDO2 CTAP2 security key")
            }
            val startJson = if (enrollMode) {
                ShadowCoreBridge.ctap2BeginEnroll(StealthStorageConfig.fido2RpId(), fidoPin)
            } else {
                val rec = storedRecord
                    ?: return Fido2ExchangeOutcome.Failure("No enrolled FIDO2 credential found on device")
                ShadowCoreBridge.ctap2BeginUnlock(rec.rpId, rec.credentialIdB64, rec.saltB64, rec.aaguidB64, fidoPin)
            }
            driveRustCtap2Loop(startJson) { cmd -> transceiveNfcCtap2(isoDep, cmd) }
        } catch (ex: Throwable) {
            ShadowCoreBridge.ctap2Abort()
            Fido2ExchangeOutcome.Failure(ex.message ?: "NFC FIDO2 exchange failed")
        } finally {
            runBestEffort { isoDep.close() }
        }
    }

    /** Enroll or unlock over a plugged-in USB-C OTG FIDO2 HID security key (`CTAPHID`) with ZERO GMS! */
    fun exchangeOverUsbDevice(
        context: Context,
        device: UsbDevice,
        enrollMode: Boolean,
        storedRecord: StoredFido2Credential?,
        fidoPin: String?,
    ): Fido2ExchangeOutcome {
        val mgr = context.getSystemService(Context.USB_SERVICE) as? UsbManager
            ?: return Fido2ExchangeOutcome.Failure("USB service unavailable")
        if (!mgr.hasPermission(device)) {
            return Fido2ExchangeOutcome.Failure("USB permission not granted for FIDO2 key")
        }
        val (intf, epIn, epOut) = findFidoHidInterface(device)
            ?: return Fido2ExchangeOutcome.Failure("USB device has no FIDO2 HID interface")
        val conn = mgr.openDevice(device)
            ?: return Fido2ExchangeOutcome.Failure("Failed to open USB FIDO2 device")
        return try {
            if (!conn.claimInterface(intf, true)) {
                return Fido2ExchangeOutcome.Failure("Could not claim USB FIDO2 HID interface")
            }
            // CTAPHID_INIT on broadcast CID FF:FF:FF:FF with 8-byte nonce
            val bcastCid = byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte())
            val nonce = ByteArray(8).also { SecureRandom().nextBytes(it) }
            val initPkts = encodeCtapHidPackets(bcastCid, CTAPHID_INIT, nonce)
            for (p in initPkts) {
                if (conn.bulkTransfer(epOut, p, p.size, 3000) < 0) {
                    return Fido2ExchangeOutcome.Failure("CTAPHID_INIT write failed")
                }
            }
            val (initCmd, initResp) = readCtapHidResponse(conn, epIn, bcastCid, timeoutMs = 5_000)
            if (initCmd != CTAPHID_INIT || initResp.size < 12) {
                return Fido2ExchangeOutcome.Failure("Invalid CTAPHID_INIT response")
            }
            val allocatedCid = initResp.copyOfRange(8, 12)

            val startJson = if (enrollMode) {
                ShadowCoreBridge.ctap2BeginEnroll(StealthStorageConfig.fido2RpId(), fidoPin)
            } else {
                val rec = storedRecord
                    ?: return Fido2ExchangeOutcome.Failure("No enrolled FIDO2 credential found on device")
                ShadowCoreBridge.ctap2BeginUnlock(rec.rpId, rec.credentialIdB64, rec.saltB64, rec.aaguidB64, fidoPin)
            }
            driveRustCtap2Loop(startJson) { cmd ->
                transceiveUsbCtap2(conn, epIn, epOut, allocatedCid, cmd)
            }
        } catch (ex: Throwable) {
            ShadowCoreBridge.ctap2Abort()
            Fido2ExchangeOutcome.Failure(ex.message ?: "USB-C FIDO2 exchange failed")
        } finally {
            runBestEffort { conn.releaseInterface(intf) }
            runBestEffort { conn.close() }
        }
    }
}
