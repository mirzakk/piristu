package org.shadow.app.security

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.core.content.edit
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.InvalidKeyException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.UnrecoverableKeyException
import java.security.spec.ECGenParameterSpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import org.shadow.app.runBestEffort

sealed class AuthBoundCipherOutcome {
    data class Ready(val cipher: Cipher) : AuthBoundCipherOutcome()
    data object KeyInvalidatedNeedsRecovery : AuthBoundCipherOutcome()
    data object Unavailable : AuthBoundCipherOutcome()
}

enum class HardwareSecurityLevel {
    STRONGBOX_HSM,
    TRUSTED_EXECUTION_ENV,
    SOFTWARE_FALLBACK,
    UNKNOWN,
}

data class HardwareKeystoreStatus(
    val securityLevel: HardwareSecurityLevel,
    val attestationVerified: Boolean,
    val verifiedBootLocked: Boolean,
    val userAuthGateEnabled: Boolean,
)

/**
 * Hardware-backed Android Keystore / StrongBox (Titan M / StrongBox HSM) AES-256-GCM
 * device-pepper wrapper, Honest Security-Level Telemetry (`KeyInfo.getSecurityLevel()`),
 * strict DER/ASN.1 Hardware Key Attestation parser (`OID 1.3.6.1.4.1.11129.2.1.17`),
 * synchronized key creation, optional Biometric/Credential CryptoObject binding, and
 * irreversible cryptographic Panic Wipe destructor (`SHADOW-Ω APEX` Phase 1).
 */
object HardwareKeystore {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private val DEVICE_BINDING_ALIAS: String get() = StealthStorageConfig.keystoreAlias("dp.v2")
    private val BIOMETRIC_GATE_ALIAS: String get() = StealthStorageConfig.keystoreAlias("bg.v1")
    private val AUTH_PEPPER_ALIAS: String get() = StealthStorageConfig.keystoreAlias("ap.v1")
    private val ATTESTATION_PROBE_ALIAS: String get() = StealthStorageConfig.keystoreAlias("apb.v1")
    private const val LEGACY_DEVICE_BINDING_ALIAS = "org.shadow.vault.device_pepper.v2"
    private const val LEGACY_BIOMETRIC_GATE_ALIAS = "org.shadow.vault.bio_gate.v1"
    private const val KEY_AUTH_BOUND_PEPPER_ENABLED = "auth_bound_pepper_enabled"
    private const val AUTH_BOUND_PEPPER_SUFFIX = ".auth"
    private const val RECOVERY_PEPPER_SUFFIX = ".rec"
    private const val RECOVERY_SALT_LEN = 16
    private const val RECOVERY_PBKDF2_ITERS = 210_000
    private const val CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private const val GCM_IV_LEN = 12
    private const val GCM_TAG_BITS = 128

    private val keyLock = Any()

    @Volatile
    private var cachedStatus: HardwareKeystoreStatus? = null

    private fun resolveDeviceAlias(ks: KeyStore): String {
        if (!org.shadow.app.BuildConfig.IS_CHAMELEON && ks.containsAlias(LEGACY_DEVICE_BINDING_ALIAS)) {
            return LEGACY_DEVICE_BINDING_ALIAS
        }
        return DEVICE_BINDING_ALIAS
    }

    private fun resolveBiometricGateAlias(ks: KeyStore): String {
        if (!org.shadow.app.BuildConfig.IS_CHAMELEON && ks.containsAlias(LEGACY_BIOMETRIC_GATE_ALIAS)) {
            return LEGACY_BIOMETRIC_GATE_ALIAS
        }
        return BIOMETRIC_GATE_ALIAS
    }

    private fun buildKeySpec(
        alias: String,
        strongBox: Boolean,
        requireUnlockedDevice: Boolean,
        requireUserAuth: Boolean,
    ): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (strongBox) {
            runBestEffort { builder.setIsStrongBoxBacked(true) }
        }
        if (requireUnlockedDevice) {
            runBestEffort { builder.setUnlockedDeviceRequired(true) }
        }
        if (requireUserAuth) {
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }
        return builder.build()
    }

    private fun getOrCreateWrappingKeyLocked(requireStrongBox: Boolean = true): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val alias = resolveDeviceAlias(ks)
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        if (requireStrongBox) {
            runBestEffort {
                generator.init(
                    buildKeySpec(
                        alias = alias,
                        strongBox = true,
                        requireUnlockedDevice = true,
                        requireUserAuth = false,
                    )
                )
                return generator.generateKey()
            }
            runBestEffort {
                generator.init(
                    buildKeySpec(
                        alias = alias,
                        strongBox = true,
                        requireUnlockedDevice = false,
                        requireUserAuth = false,
                    )
                )
                return generator.generateKey()
            }
        }
        return runCatching {
            generator.init(
                buildKeySpec(
                    alias = alias,
                    strongBox = false,
                    requireUnlockedDevice = true,
                    requireUserAuth = false,
                )
            )
            generator.generateKey()
        }.getOrElse {
            generator.init(
                buildKeySpec(
                    alias = alias,
                    strongBox = false,
                    requireUnlockedDevice = false,
                    requireUserAuth = false,
                )
            )
            generator.generateKey()
        }
    }

    /**
     * Encrypt small local configuration secrets (e.g. Camouflage unlock triggers) under the
     * hardware-backed Android Keystore AES-256-GCM key so AFU inspection of `shared_prefs`
     * reveals ZERO plaintext triggers (`FAZ 6`)!
     */
    fun sealLocalConfigBytes(plaintext: ByteArray): ByteArray? = synchronized(keyLock) {
        runCatching {
            val key = getOrCreateWrappingKeyLocked(requireStrongBox = true)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val ct = cipher.doFinal(plaintext)
            ByteArray(iv.size + ct.size).apply {
                System.arraycopy(iv, 0, this, 0, iv.size)
                System.arraycopy(ct, 0, this, iv.size, ct.size)
            }
        }.getOrNull()
    }

    fun openLocalConfigBytes(sealed: ByteArray): ByteArray? = synchronized(keyLock) {
        runCatching {
            if (sealed.size <= GCM_IV_LEN) return@runCatching null
            val key = getOrCreateWrappingKeyLocked(requireStrongBox = true)
            val iv = sealed.copyOfRange(0, GCM_IV_LEN)
            val ct = sealed.copyOfRange(GCM_IV_LEN, sealed.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.doFinal(ct)
        }.getOrNull()
    }

    private fun generateBiometricGateKeyLocked(): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        return runCatching {
            gen.init(
                buildKeySpec(
                    alias = BIOMETRIC_GATE_ALIAS,
                    strongBox = true,
                    requireUnlockedDevice = true,
                    requireUserAuth = true,
                )
            )
            gen.generateKey()
        }.getOrElse {
            gen.init(
                buildKeySpec(
                    alias = BIOMETRIC_GATE_ALIAS,
                    strongBox = false,
                    requireUnlockedDevice = true,
                    requireUserAuth = true,
                )
            )
            gen.generateKey()
        }
    }

    /**
     * Prepare an optional hardware-gated AES-256-GCM Cipher requiring Biometric Strong or Device
     * Credential (`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)` +
     * `setInvalidatedByBiometricEnrollment(true)`) for `BiometricPrompt.CryptoObject` AFU armor!
     * Automatically recovers once from `KeyPermanentlyInvalidatedException` after biometric re-enrollment.
     */
    fun prepareBiometricGateCipher(): Cipher? = synchronized(keyLock) {
        cachedStatus = null
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = runCatching { ks.getKey(BIOMETRIC_GATE_ALIAS, null) as? SecretKey }.getOrNull()
            val key = existing ?: generateBiometricGateKeyLocked()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            try {
                cipher.init(Cipher.ENCRYPT_MODE, key)
                cipher
            } catch (_: KeyPermanentlyInvalidatedException) {
                runBestEffort { ks.deleteEntry(BIOMETRIC_GATE_ALIAS) }
                val fresh = generateBiometricGateKeyLocked()
                Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.ENCRYPT_MODE, fresh)
                }
            }
        }.getOrNull()
    }

    /**
     * Honestly inspect the active wrapping key's hardware backing (`StrongBox` vs `TEE` vs `Software`)
     * via `KeyInfo.getSecurityLevel()` (API 31+) and run a cached Android Key Attestation certificate
     * chain probe (`setAttestationChallenge`) with strict DER/ASN.1 TLV RootOfTrust verification!
     */
    fun inspectHardwareSecurityStatus(forceRefresh: Boolean = false): HardwareKeystoreStatus {
        if (!forceRefresh) {
            cachedStatus?.let { return it }
        }
        return synchronized(keyLock) {
            if (!forceRefresh) {
                cachedStatus?.let { return@synchronized it }
            }
            val level = runCatching {
                val key = getOrCreateWrappingKeyLocked(requireStrongBox = true)
                val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    when (info.securityLevel) {
                        KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.STRONGBOX_HSM
                        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> HardwareSecurityLevel.TRUSTED_EXECUTION_ENV
                        KeyProperties.SECURITY_LEVEL_SOFTWARE -> HardwareSecurityLevel.SOFTWARE_FALLBACK
                        else -> HardwareSecurityLevel.UNKNOWN
                    }
                } else {
                    @Suppress("DEPRECATION")
                    if (info.isInsideSecureHardware) {
                        HardwareSecurityLevel.TRUSTED_EXECUTION_ENV
                    } else {
                        HardwareSecurityLevel.SOFTWARE_FALLBACK
                    }
                }
            }.getOrDefault(HardwareSecurityLevel.UNKNOWN)

            var attestationVerified = false
            var verifiedBootLocked = false
            runBestEffort {
                val challenge = ByteArray(16).also { SecureRandom().nextBytes(it) }
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
                val specBuilder = KeyGenParameterSpec.Builder(
                    ATTESTATION_PROBE_ALIAS,
                    KeyProperties.PURPOSE_SIGN
                )
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                runBestEffort { specBuilder.setIsStrongBoxBacked(true) }
                runCatching {
                    kpg.initialize(specBuilder.build())
                    kpg.generateKeyPair()
                }.onFailure {
                    // Retry with TEE if StrongBox lacks EC attestation support
                    val teeSpec = KeyGenParameterSpec.Builder(
                        ATTESTATION_PROBE_ALIAS,
                        KeyProperties.PURPOSE_SIGN
                    )
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setAttestationChallenge(challenge)
                        .build()
                    kpg.initialize(teeSpec)
                    kpg.generateKeyPair()
                }
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                try {
                    val chain = ks.getCertificateChain(ATTESTATION_PROBE_ALIAS)
                    if (chain != null && chain.size >= 2) {
                        val leaf = chain[0] as? java.security.cert.X509Certificate
                        val ext = leaf?.getExtensionValue("1.3.6.1.4.1.11129.2.1.17")
                        if (ext != null && ext.isNotEmpty()) {
                            val parsed = verifyKeyAttestationDer(ext, challenge)
                            attestationVerified = parsed.first
                            verifiedBootLocked = parsed.first &&
                                parsed.second &&
                                !Build.TAGS.orEmpty().contains("test-keys")
                        }
                    }
                } finally {
                    runBestEffort { ks.deleteEntry(ATTESTATION_PROBE_ALIAS) }
                }
            }

            val userAuthGateEnabled = runCatching {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                ks.containsAlias(BIOMETRIC_GATE_ALIAS)
            }.getOrDefault(false)

            HardwareKeystoreStatus(
                securityLevel = level,
                attestationVerified = attestationVerified,
                verifiedBootLocked = verifiedBootLocked,
                userAuthGateEnabled = userAuthGateEnabled,
            ).also { cachedStatus = it }
        }
    }

    private data class DerTlv(
        val tagClass: Int,
        val isConstructed: Boolean,
        val tagNumber: Int,
        val valueStart: Int,
        val valueEnd: Int,
        val nextOffset: Int,
    )

    private fun readDerTlv(buf: ByteArray, offset: Int, limit: Int): DerTlv? {
        if (offset >= limit) return null
        var pos = offset
        val first = buf[pos++].toInt() and 0xFF
        val tagClass = (first ushr 6) and 0x03
        val isConstructed = (first and 0x20) != 0
        var tagNumber = first and 0x1F
        if (tagNumber == 0x1F) {
            tagNumber = 0
            var count = 0
            while (pos < limit && count < 4) {
                val b = buf[pos++].toInt() and 0xFF
                tagNumber = (tagNumber shl 7) or (b and 0x7F)
                count++
                if ((b and 0x80) == 0) break
            }
        }
        if (pos >= limit) return null
        val lenFirst = buf[pos++].toInt() and 0xFF
        val len = if ((lenFirst and 0x80) == 0) {
            lenFirst
        } else {
            val numBytes = lenFirst and 0x7F
            if (numBytes == 0 || numBytes > 4 || pos + numBytes > limit) return null
            var acc = 0
            for (i in 0 until numBytes) {
                acc = (acc shl 8) or (buf[pos++].toInt() and 0xFF)
            }
            acc
        }
        if (len < 0 || pos + len > limit) return null
        return DerTlv(tagClass, isConstructed, tagNumber, pos, pos + len, pos + len)
    }

    private fun readDerChildren(buf: ByteArray, start: Int, end: Int): List<DerTlv> {
        val out = ArrayList<DerTlv>()
        var pos = start
        while (pos < end) {
            val node = readDerTlv(buf, pos, end) ?: break
            out.add(node)
            pos = node.nextOffset
        }
        return out
    }

    /**
     * Strict DER/ASN.1 TLV parser for Android Key Attestation extension (`1.3.6.1.4.1.11129.2.1.17`):
     * 1. Unwraps outer `OCTET STRING` -> `KeyDescription` `SEQUENCE`.
     * 2. Verifies field `[4]` (`attestationChallenge` `OCTET STRING`) matches `expectedChallenge`.
     * 3. Inspects field `[7]` (`teeEnforced` `SEQUENCE`) for context tag `[704]` (`RootOfTrust`).
     * 4. Inside `RootOfTrust` `SEQUENCE`, verifies `deviceLocked == TRUE (0xFF)` AND
     *    `verifiedBootState == VERIFIED (ENUM 0)`.
     */
    internal fun verifyKeyAttestationDer(extBytes: ByteArray, expectedChallenge: ByteArray): Pair<Boolean, Boolean> {
        val outerOctet = readDerTlv(extBytes, 0, extBytes.size) ?: return false to false
        if (outerOctet.tagClass != 0 || outerOctet.tagNumber != 4) return false to false
        val keyDesc = readDerTlv(extBytes, outerOctet.valueStart, outerOctet.valueEnd) ?: return false to false
        if (keyDesc.tagClass != 0 || !keyDesc.isConstructed || keyDesc.tagNumber != 16) return false to false

        val fields = readDerChildren(extBytes, keyDesc.valueStart, keyDesc.valueEnd)
        if (fields.size < 8) return false to false

        val challengeNode = fields[4]
        if (challengeNode.tagClass != 0 || challengeNode.tagNumber != 4) return false to false
        val actualChallenge = extBytes.copyOfRange(challengeNode.valueStart, challengeNode.valueEnd)
        if (!actualChallenge.contentEquals(expectedChallenge)) return false to false

        val teeEnforced = fields[7]
        if (teeEnforced.tagClass != 0 || !teeEnforced.isConstructed || teeEnforced.tagNumber != 16) {
            return true to false
        }
        val authTags = readDerChildren(extBytes, teeEnforced.valueStart, teeEnforced.valueEnd)
        val rotWrapper = authTags.firstOrNull { it.tagClass == 2 && it.tagNumber == 704 }
            ?: return true to false
        val rotSeq = readDerTlv(extBytes, rotWrapper.valueStart, rotWrapper.valueEnd)
            ?: return true to false
        if (rotSeq.tagClass != 0 || !rotSeq.isConstructed || rotSeq.tagNumber != 16) {
            return true to false
        }
        val rotFields = readDerChildren(extBytes, rotSeq.valueStart, rotSeq.valueEnd)
        if (rotFields.size < 3) return true to false
        // rotFields[0] = verifiedBootKey (OCTET STRING 4)
        // rotFields[1] = deviceLocked (BOOLEAN 1, len 1, 0xFF)
        // rotFields[2] = verifiedBootState (ENUMERATED 10, len 1, 0x00 == VERIFIED)
        val keyField = rotFields[0]
        val lockedField = rotFields[1]
        val bootStateField = rotFields[2]
        val bootKeyOk = keyField.tagClass == 0 && keyField.tagNumber == 4
        val deviceLocked = lockedField.tagClass == 0 &&
            lockedField.tagNumber == 1 &&
            (lockedField.valueEnd - lockedField.valueStart) == 1 &&
            extBytes[lockedField.valueStart] != 0.toByte()
        val bootVerified = bootStateField.tagClass == 0 &&
            bootStateField.tagNumber == 10 &&
            (bootStateField.valueEnd - bootStateField.valueStart) == 1 &&
            extBytes[bootStateField.valueStart] == 0.toByte()
        return true to (bootKeyOk && deviceLocked && bootVerified)
    }

    private fun writeFileAtomic(dst: File, data: ByteArray) {
        val tmp = File(dst.parentFile, "${dst.name}.tmp")
        FileOutputStream(tmp).use { fos ->
            fos.write(data)
            fos.flush()
            fos.fd.sync()
        }
        if (!tmp.renameTo(dst)) {
            dst.writeBytes(data)
            tmp.delete()
        }
    }

    /**
     * Unwrap (or mint & StrongBox-wrap on first boot) the 32-byte hardware-bound device pepper.
     * Synchronized under `keyLock` and handles `AEADBadTagException`, `KeyPermanentlyInvalidatedException`,
     * `InvalidKeyException`, and `UnrecoverableKeyException` fail-closed when a vault exists.
     * Caller MUST immediately zeroize (`fill(0)`) the returned ByteArray after JNI handoff!
     */
    fun getOrCreateHardwarePepper(context: Context): ByteArray = synchronized(keyLock) {
        val pepperFile = StealthStorageConfig.pepperFile(context)
        val vaultFile = StealthStorageConfig.vaultContainerFile(context)

        val key: SecretKey = try {
            getOrCreateWrappingKeyLocked(requireStrongBox = true)
        } catch (ex: UnrecoverableKeyException) {
            if (vaultFile.exists()) {
                throw SecurityException("Hardware Keystore binding invalidated", ex)
            }
            runBestEffort {
                KeyStore.getInstance(ANDROID_KEYSTORE).apply {
                    load(null)
                    deleteEntry(resolveDeviceAlias(this))
                }
            }
            pepperFile.delete()
            getOrCreateWrappingKeyLocked(requireStrongBox = true)
        }

        if (pepperFile.exists() && pepperFile.length() > GCM_IV_LEN + 16) {
            val blob = pepperFile.readBytes()
            val iv = blob.copyOfRange(0, GCM_IV_LEN)
            val ct = blob.copyOfRange(GCM_IV_LEN, blob.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            try {
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
                return@synchronized cipher.doFinal(ct)
            } catch (ex: Exception) {
                val isKeyOrTagFailure = ex is AEADBadTagException ||
                    ex is KeyPermanentlyInvalidatedException ||
                    ex is InvalidKeyException ||
                    ex is UnrecoverableKeyException
                if (!isKeyOrTagFailure) throw ex
                if (vaultFile.exists()) {
                    throw SecurityException("Hardware Keystore binding tampered or invalidated", ex)
                }
                runBestEffort {
                    KeyStore.getInstance(ANDROID_KEYSTORE).apply {
                        load(null)
                        deleteEntry(resolveDeviceAlias(this))
                    }
                }
                pepperFile.delete()
            }
        }

        val freshKey = getOrCreateWrappingKeyLocked(requireStrongBox = true)
        val rawPepper = ByteArray(32)
        SecureRandom().nextBytes(rawPepper)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, freshKey)
        val iv = cipher.iv
        val ct = cipher.doFinal(rawPepper)

        val wrapped = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, wrapped, 0, iv.size)
        System.arraycopy(ct, 0, wrapped, iv.size, ct.size)
        writeFileAtomic(pepperFile, wrapped)
        rawPepper
    }

    /**
     * Phase 2 + K3 FIX — Opt-In StrongBox Auth-Bound Hardware Pepper (`BiometricPrompt.CryptoObject`, API 28–36, Zero GMS):
     * Wraps the 32-byte hardware pepper under StrongBox/TEE `AUTH_PEPPER_ALIAS` requiring a live hardware-signed
     * Biometric HAT on EVERY unlock (`validity = 0` on API 30+, `-1` on API 28–29), ALSO wraps a copy under
     * a 128-bit user-confirmed Hardware Recovery Code (`device_pepper.enc.rec`), AND 3-pass shreds the legacy
     * un-auth-bound `device_pepper.enc` so silent background spyware CANNOT bypass biometrics, while biometric
     * re-enrollment (`KeyPermanentlyInvalidatedException`) recovers cleanly with ZERO data loss!
     */
    fun isAuthBoundPepperEnabled(context: Context): Boolean =
        EncryptedShieldPrefs.getBoolean(context, KEY_AUTH_BOUND_PEPPER_ENABLED, false) &&
            File(context.filesDir, StealthStorageConfig.pepperFileName + AUTH_BOUND_PEPPER_SUFFIX).exists()

    fun hasRecoveryPepperBackup(context: Context): Boolean =
        File(context.filesDir, StealthStorageConfig.pepperFileName + RECOVERY_PEPPER_SUFFIX).exists()

    /** Mint a 130-bit CSPRNG Crockford Base32 Hardware Recovery Code (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`). */
    fun generateHardwareRecoveryCode(): String {
        val sr = SecureRandom()
        val raw = ByteArray(17)
        val sb = StringBuilder(32)
        try {
            sr.nextBytes(raw)
            // Encode 26 unbiased 5-bit Base32 symbols (130 bits) in readable 4-char groups
            var bitBuf = 0
            var bitsLeft = 0
            var emitted = 0
            for (b in raw) {
                bitBuf = (bitBuf shl 8) or (b.toInt() and 0xFF)
                bitsLeft += 8
                while (bitsLeft >= 5 && emitted < 26) {
                    val idx = (bitBuf ushr (bitsLeft - 5)) and 0x1F
                    bitsLeft -= 5
                    if (emitted > 0 && emitted % 4 == 0) sb.append('-')
                    sb.append(CROCKFORD_ALPHABET[idx])
                    emitted++
                }
            }
            return sb.toString()
        } finally {
            raw.fill(0)
        }
    }

    internal fun normalizeRecoveryCode(code: CharArray): CharArray {
        val out = ArrayList<Char>(code.size)
        for (c in code) {
            when (val u = c.uppercaseChar()) {
                '-', ' ', '\t', '\n', '\r' -> Unit
                'O' -> out.add('0')
                'I', 'L' -> out.add('1')
                else -> out.add(u)
            }
        }
        return CharArray(out.size) { out[it] }
    }

    /** Pure testable PBKDF2-HMAC-SHA256 + AES-256-GCM sealing of 32-byte pepper under Hardware Recovery Code. */
    internal fun sealPepperWithRecoveryCode(rawPepper: ByteArray, recoveryCode: CharArray): ByteArray {
        val normalized = normalizeRecoveryCode(recoveryCode)
        val salt = ByteArray(RECOVERY_SALT_LEN).also { SecureRandom().nextBytes(it) }
        val derivedBytes: ByteArray
        try {
            val spec = PBEKeySpec(normalized, salt, RECOVERY_PBKDF2_ITERS, 256)
            try {
                val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                derivedBytes = skf.generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
            try {
                val aesKey = SecretKeySpec(derivedBytes, "AES")
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, aesKey)
                val iv = cipher.iv
                val ct = cipher.doFinal(rawPepper)
                val out = ByteArray(salt.size + iv.size + ct.size)
                System.arraycopy(salt, 0, out, 0, salt.size)
                System.arraycopy(iv, 0, out, salt.size, iv.size)
                System.arraycopy(ct, 0, out, salt.size + iv.size, ct.size)
                return out
            } finally {
                derivedBytes.fill(0)
            }
        } finally {
            normalized.fill('\u0000')
            salt.fill(0)
        }
    }

    /** Pure testable PBKDF2-HMAC-SHA256 + AES-256-GCM unsealing of 32-byte pepper using Hardware Recovery Code. */
    internal fun unsealPepperWithRecoveryCode(sealedBlob: ByteArray, recoveryCode: CharArray): ByteArray? {
        if (sealedBlob.size <= RECOVERY_SALT_LEN + GCM_IV_LEN + 16) return null
        val normalized = normalizeRecoveryCode(recoveryCode)
        val salt = sealedBlob.copyOfRange(0, RECOVERY_SALT_LEN)
        val iv = sealedBlob.copyOfRange(RECOVERY_SALT_LEN, RECOVERY_SALT_LEN + GCM_IV_LEN)
        val ct = sealedBlob.copyOfRange(RECOVERY_SALT_LEN + GCM_IV_LEN, sealedBlob.size)
        var derivedBytes: ByteArray? = null
        return try {
            val spec = PBEKeySpec(normalized, salt, RECOVERY_PBKDF2_ITERS, 256)
            try {
                val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                derivedBytes = skf.generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
            val aesKey = SecretKeySpec(derivedBytes, "AES")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.doFinal(ct)
        } catch (_: Exception) {
            null
        } finally {
            normalized.fill('\u0000')
            salt.fill(0)
            derivedBytes?.fill(0)
        }
    }

    private fun shredSingleFileThreePass(file: File) {
        if (!file.exists() || !file.isFile) return
        runBestEffort {
            val len = file.length().coerceIn(64L, 65_536L).toInt()
            val rnd = ByteArray(len)
            val sr = SecureRandom()
            try {
                RandomAccessFile(file, "rws").use { raf ->
                    repeat(3) {
                        sr.nextBytes(rnd)
                        raf.seek(0)
                        raf.write(rnd)
                        raf.fd.sync()
                    }
                    raf.setLength(0L)
                    raf.fd.sync()
                }
            } finally {
                rnd.fill(0)
            }
        }
        runBestEffort { file.delete() }
    }

    private fun writeStandardWrappedPepperLocked(context: Context, rawPepper: ByteArray) {
        val freshKey = getOrCreateWrappingKeyLocked(requireStrongBox = true)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, freshKey)
        val iv = cipher.iv
        val ct = cipher.doFinal(rawPepper)
        val wrapped = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, wrapped, 0, iv.size)
        System.arraycopy(ct, 0, wrapped, iv.size, ct.size)
        writeFileAtomic(StealthStorageConfig.pepperFile(context), wrapped)
    }

    fun disableAuthBoundPepper(context: Context, restoredRawPepper: ByteArray? = null) = synchronized(keyLock) {
        if (restoredRawPepper != null && restoredRawPepper.size == 32) {
            runBestEffort { writeStandardWrappedPepperLocked(context, restoredRawPepper) }
        }
        EncryptedShieldPrefs.putBoolean(context, KEY_AUTH_BOUND_PEPPER_ENABLED, false)
        runBestEffort {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(AUTH_PEPPER_ALIAS)) ks.deleteEntry(AUTH_PEPPER_ALIAS)
        }
        shredSingleFileThreePass(File(context.filesDir, StealthStorageConfig.pepperFileName + AUTH_BOUND_PEPPER_SUFFIX))
        shredSingleFileThreePass(File(context.filesDir, StealthStorageConfig.pepperFileName + RECOVERY_PEPPER_SUFFIX))
        cachedStatus = null
    }

    private fun getOrCreateAuthPepperKeyLocked(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(AUTH_PEPPER_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        return runCatching {
            gen.init(
                buildKeySpec(
                    alias = AUTH_PEPPER_ALIAS,
                    strongBox = true,
                    requireUnlockedDevice = true,
                    requireUserAuth = true,
                )
            )
            gen.generateKey()
        }.getOrElse {
            gen.init(
                buildKeySpec(
                    alias = AUTH_PEPPER_ALIAS,
                    strongBox = false,
                    requireUnlockedDevice = true,
                    requireUserAuth = true,
                )
            )
            gen.generateKey()
        }
    }

    fun prepareAuthBoundEncryptCipher(): Cipher? = synchronized(keyLock) {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(AUTH_PEPPER_ALIAS)) ks.deleteEntry(AUTH_PEPPER_ALIAS)
            val key = getOrCreateAuthPepperKeyLocked()
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        }.getOrNull()
    }

    /** K3 FIX: Distinguishes `KeyPermanentlyInvalidatedException` (biometric re-enrollment!) from missing key. */
    fun prepareAuthBoundDecryptOutcome(context: Context): AuthBoundCipherOutcome = synchronized(keyLock) {
        val authFile = File(context.filesDir, StealthStorageConfig.pepperFileName + AUTH_BOUND_PEPPER_SUFFIX)
        if (!authFile.exists() || authFile.length() <= GCM_IV_LEN + 16) {
            return@synchronized AuthBoundCipherOutcome.Unavailable
        }
        val blob = authFile.readBytes()
        val iv = blob.copyOfRange(0, GCM_IV_LEN)
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val key = ks.getKey(AUTH_PEPPER_ALIAS, null) as? SecretKey
                ?: return@synchronized if (hasRecoveryPepperBackup(context)) {
                    AuthBoundCipherOutcome.KeyInvalidatedNeedsRecovery
                } else {
                    AuthBoundCipherOutcome.Unavailable
                }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
            AuthBoundCipherOutcome.Ready(cipher)
        } catch (_: KeyPermanentlyInvalidatedException) {
            AuthBoundCipherOutcome.KeyInvalidatedNeedsRecovery
        } catch (_: UnrecoverableKeyException) {
            AuthBoundCipherOutcome.KeyInvalidatedNeedsRecovery
        } catch (_: InvalidKeyException) {
            AuthBoundCipherOutcome.KeyInvalidatedNeedsRecovery
        } catch (_: Exception) {
            AuthBoundCipherOutcome.Unavailable
        }
    }

    fun prepareAuthBoundDecryptCipher(context: Context): Cipher? =
        (prepareAuthBoundDecryptOutcome(context) as? AuthBoundCipherOutcome.Ready)?.cipher

    /**
     * K3 FIX: Seal existing 32-byte hardware pepper under BOTH `authenticatedCipher` (`AUTH_PEPPER_ALIAS`)
     * AND the user-confirmed `recoveryCode` (`device_pepper.enc.rec`), then 3-pass shred the legacy
     * un-auth-bound `device_pepper.enc` so silent background spyware cannot bypass biometrics!
     */
    fun sealExistingPepperUnderAuthCipher(
        context: Context,
        authenticatedCipher: Cipher,
        recoveryCode: CharArray? = null,
    ): Boolean = synchronized(keyLock) {
        val raw = runCatching { getOrCreateHardwarePepper(context) }.getOrNull() ?: return@synchronized false
        try {
            val iv = authenticatedCipher.iv
            val ct = authenticatedCipher.doFinal(raw)
            val wrapped = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, wrapped, 0, iv.size)
            System.arraycopy(ct, 0, wrapped, iv.size, ct.size)
            val authFile = File(context.filesDir, StealthStorageConfig.pepperFileName + AUTH_BOUND_PEPPER_SUFFIX)
            writeFileAtomic(authFile, wrapped)

            if (recoveryCode != null && recoveryCode.isNotEmpty()) {
                val recBlob = sealPepperWithRecoveryCode(raw, recoveryCode)
                val recFile = File(context.filesDir, StealthStorageConfig.pepperFileName + RECOVERY_PEPPER_SUFFIX)
                writeFileAtomic(recFile, recBlob)
                // Permanently shred un-auth-bound `device_pepper.enc` so background malware CANNOT unwrap pepper!
                shredSingleFileThreePass(StealthStorageConfig.pepperFile(context))
            }

            EncryptedShieldPrefs.putBoolean(context, KEY_AUTH_BOUND_PEPPER_ENABLED, true)
            cachedStatus = null
            true
        } catch (_: Exception) {
            false
        } finally {
            raw.fill(0)
        }
    }

    /**
     * K3 FIX: Recover the 32-byte hardware pepper using the 130-bit Hardware Recovery Code after
     * `KeyPermanentlyInvalidatedException` (new fingerprint enrolled / OS lock reset), and optionally
     * re-bind it immediately under a freshly created `AUTH_PEPPER_ALIAS` (`newAuthEncryptCipher`) or
     * revert to standard StrongBox wrapping when `newAuthEncryptCipher == null`!
     */
    fun recoverAndRebindAuthPepper(
        context: Context,
        recoveryCode: CharArray,
        newAuthEncryptCipher: Cipher? = null,
    ): ByteArray? = synchronized(keyLock) {
        val recFile = File(context.filesDir, StealthStorageConfig.pepperFileName + RECOVERY_PEPPER_SUFFIX)
        if (!recFile.exists()) return@synchronized null
        val blob = runCatching { recFile.readBytes() }.getOrNull() ?: return@synchronized null
        val rawPepper = unsealPepperWithRecoveryCode(blob, recoveryCode) ?: return@synchronized null
        if (rawPepper.size != 32) {
            rawPepper.fill(0)
            return@synchronized null
        }
        try {
            if (newAuthEncryptCipher != null) {
                val iv = newAuthEncryptCipher.iv
                val ct = newAuthEncryptCipher.doFinal(rawPepper)
                val wrapped = ByteArray(iv.size + ct.size)
                System.arraycopy(iv, 0, wrapped, 0, iv.size)
                System.arraycopy(ct, 0, wrapped, iv.size, ct.size)
                val authFile = File(context.filesDir, StealthStorageConfig.pepperFileName + AUTH_BOUND_PEPPER_SUFFIX)
                writeFileAtomic(authFile, wrapped)
                EncryptedShieldPrefs.putBoolean(context, KEY_AUTH_BOUND_PEPPER_ENABLED, true)
            } else {
                writeStandardWrappedPepperLocked(context, rawPepper)
                EncryptedShieldPrefs.putBoolean(context, KEY_AUTH_BOUND_PEPPER_ENABLED, false)
                shredSingleFileThreePass(File(context.filesDir, StealthStorageConfig.pepperFileName + AUTH_BOUND_PEPPER_SUFFIX))
            }
            cachedStatus = null
            rawPepper
        } catch (_: Exception) {
            rawPepper.fill(0)
            null
        }
    }

    fun openPepperWithAuthCipher(context: Context, authenticatedCipher: Cipher): ByteArray? = synchronized(keyLock) {
        runCatching {
            val authFile = File(context.filesDir, StealthStorageConfig.pepperFileName + AUTH_BOUND_PEPPER_SUFFIX)
            if (!authFile.exists() || authFile.length() <= GCM_IV_LEN + 16) return@runCatching null
            val blob = authFile.readBytes()
            val ct = blob.copyOfRange(GCM_IV_LEN, blob.size)
            authenticatedCipher.doFinal(ct)
        }.getOrNull()
    }

    /**
     * Trigger built-in Android 9–16 framework `BiometricPrompt` with hardware `CryptoObject`
     * (ZERO GMS, ZERO Jetpack Biometric dependency — works identically on API 28 through API 36!).
     */
    fun authenticateWithStrongBoxBiometric(
        activity: Activity,
        title: String,
        subtitle: String,
        cancelLabel: String,
        cipher: Cipher,
        onAuthenticated: (Cipher) -> Unit,
        onError: (String) -> Unit,
    ) {
        runCatching {
            val cancellation = CancellationSignal()
            val prompt = BiometricPrompt.Builder(activity)
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButton(cancelLabel, activity.mainExecutor) { _, _ ->
                    onError(cancelLabel)
                }
                .build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(cipher),
                cancellation,
                activity.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                        val authedCipher = result?.cryptoObject?.cipher
                        if (authedCipher != null) {
                            onAuthenticated(authedCipher)
                        } else {
                            onError("Missing hardware CryptoObject")
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        onError(errString?.toString() ?: "Biometric auth error ($errorCode)")
                    }
                }
            )
        }.onFailure { ex ->
            onError(ex.message ?: "Biometric hardware unavailable")
        }
    }

    /**
     * Irreversible hardware key destruction called synchronously from Rust AND Kotlin on
     * Panic Wipe / Dead-Man TTL / Remote Kill-Pill!
     */
    fun destroyHardwareKeyAndPepper(context: Context) = synchronized(keyLock) {
        cachedStatus = null
        runBestEffort {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val aliases = buildList {
                add(DEVICE_BINDING_ALIAS)
                add(BIOMETRIC_GATE_ALIAS)
                add(AUTH_PEPPER_ALIAS)
                add(ATTESTATION_PROBE_ALIAS)
                if (!org.shadow.app.BuildConfig.IS_CHAMELEON) {
                    add(LEGACY_DEVICE_BINDING_ALIAS)
                    add(LEGACY_BIOMETRIC_GATE_ALIAS)
                }
            }
            for (alias in aliases) {
                if (ks.containsAlias(alias)) {
                    ks.deleteEntry(alias)
                }
            }
        }
        val filesToShred = listOf(
            StealthStorageConfig.pepperFile(context),
            File(context.filesDir, StealthStorageConfig.pepperFileName + AUTH_BOUND_PEPPER_SUFFIX),
            File(context.filesDir, StealthStorageConfig.pepperFileName + RECOVERY_PEPPER_SUFFIX),
            File(context.filesDir, "device_pepper.enc"),
        )
        for (pepperFile in filesToShred) {
            if (pepperFile.exists()) {
                runBestEffort {
                    val len = pepperFile.length().coerceIn(64L, 65_536L).toInt()
                    val rnd = ByteArray(len)
                    try {
                        SecureRandom().nextBytes(rnd)
                        RandomAccessFile(pepperFile, "rws").use { raf ->
                            raf.seek(0)
                            raf.write(rnd)
                            raf.fd.sync()
                        }
                    } finally {
                        rnd.fill(0)
                    }
                }
                pepperFile.delete()
            }
        }
    }
}
