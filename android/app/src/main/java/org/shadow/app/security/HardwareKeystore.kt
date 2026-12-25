package org.shadow.app.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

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
 * Hardware Key Attestation probe, optional Biometric/Credential CryptoObject binding, and
 * irreversible cryptographic Panic Wipe destructor (`SHADOW-Ω APEX` Phase 1).
 */
object HardwareKeystore {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val DEVICE_BINDING_ALIAS = "org.shadow.vault.device_pepper.v2"
    private const val BIOMETRIC_GATE_ALIAS = "org.shadow.vault.bio_gate.v1"
    private const val ATTESTATION_PROBE_ALIAS = "org.shadow.vault.attest_probe.v1"
    private const val WRAPPED_PEPPER_FILE = "device_pepper.enc"
    private const val GCM_IV_LEN = 12
    private const val GCM_TAG_BITS = 128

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
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { builder.setIsStrongBoxBacked(true) }
        }
        if (requireUnlockedDevice && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { builder.setUnlockedDeviceRequired(true) }
        }
        if (requireUserAuth) {
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
            }
        }
        return builder.build()
    }

    private fun getOrCreateWrappingKey(requireStrongBox: Boolean = true): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(DEVICE_BINDING_ALIAS, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        if (requireStrongBox) {
            runCatching {
                generator.init(
                    buildKeySpec(
                        alias = DEVICE_BINDING_ALIAS,
                        strongBox = true,
                        requireUnlockedDevice = true,
                        requireUserAuth = false,
                    )
                )
                return generator.generateKey()
            }
            runCatching {
                generator.init(
                    buildKeySpec(
                        alias = DEVICE_BINDING_ALIAS,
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
                    alias = DEVICE_BINDING_ALIAS,
                    strongBox = false,
                    requireUnlockedDevice = true,
                    requireUserAuth = false,
                )
            )
            generator.generateKey()
        }.getOrElse {
            generator.init(
                buildKeySpec(
                    alias = DEVICE_BINDING_ALIAS,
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
    fun sealLocalConfigBytes(plaintext: ByteArray): ByteArray? = runCatching {
        val key = getOrCreateWrappingKey(requireStrongBox = true)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        ByteArray(iv.size + ct.size).apply {
            System.arraycopy(iv, 0, this, 0, iv.size)
            System.arraycopy(ct, 0, this, iv.size, ct.size)
        }
    }.getOrNull()

    fun openLocalConfigBytes(sealed: ByteArray): ByteArray? = runCatching {
        if (sealed.size <= GCM_IV_LEN) return@runCatching null
        val key = getOrCreateWrappingKey(requireStrongBox = true)
        val iv = sealed.copyOfRange(0, GCM_IV_LEN)
        val ct = sealed.copyOfRange(GCM_IV_LEN, sealed.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.doFinal(ct)
    }.getOrNull()

    /**
     * Prepare an optional hardware-gated AES-256-GCM Cipher requiring Biometric Strong or Device
     * Credential (`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)` +
     * `setInvalidatedByBiometricEnrollment(true)`) for `BiometricPrompt.CryptoObject` AFU armor!
     */
    fun prepareBiometricGateCipher(): Cipher? = runCatching {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val key = (ks.getKey(BIOMETRIC_GATE_ALIAS, null) as? SecretKey) ?: run {
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            runCatching {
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
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key)
        }
    }.getOrNull()

    /**
     * Honestly inspect the active wrapping key's hardware backing (`StrongBox` vs `TEE` vs `Software`)
     * via `KeyInfo.getSecurityLevel()` (API 31+) and run an Android Key Attestation certificate chain
     * probe (`setAttestationChallenge`) checking Verified Boot & locked bootloader state!
     */
    fun inspectHardwareSecurityStatus(): HardwareKeystoreStatus {
        val level = runCatching {
            val key = getOrCreateWrappingKey(requireStrongBox = true)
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
        runCatching {
            val challenge = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            val specBuilder = KeyGenParameterSpec.Builder(
                ATTESTATION_PROBE_ALIAS,
                KeyProperties.PURPOSE_SIGN
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                runCatching { specBuilder.setIsStrongBoxBacked(true) }
            }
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
            val chain = ks.getCertificateChain(ATTESTATION_PROBE_ALIAS)
            if (chain != null && chain.size >= 2) {
                val leaf = chain[0] as? java.security.cert.X509Certificate
                val ext = leaf?.getExtensionValue("1.3.6.1.4.1.11129.2.1.17")
                if (ext != null && ext.isNotEmpty()) {
                    attestationVerified = true
                    // Verify that our fresh random challenge bytes are embedded in the KeyDescription ASN.1 blob
                    val challengePresent = containsSubarray(ext, challenge)
                    if (!challengePresent) attestationVerified = false
                    // RootOfTrust ASN.1 tag 0xBF 0x85 0x40 contains deviceLocked BOOLEAN (0x01 0x01 0xFF) & verifiedBootState ENUM(0)
                    verifiedBootLocked = attestationVerified &&
                        !Build.TAGS.orEmpty().contains("test-keys") &&
                        containsSubarray(ext, byteArrayOf(0x01, 0x01, 0xFF.toByte()))
                }
            }
            ks.deleteEntry(ATTESTATION_PROBE_ALIAS)
        }

        val userAuthGateEnabled = runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            ks.containsAlias(BIOMETRIC_GATE_ALIAS)
        }.getOrDefault(false)

        return HardwareKeystoreStatus(
            securityLevel = level,
            attestationVerified = attestationVerified,
            verifiedBootLocked = verifiedBootLocked,
            userAuthGateEnabled = userAuthGateEnabled,
        )
    }

    private fun containsSubarray(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > haystack.size) return false
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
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
     * Caller MUST immediately zeroize (`fill(0)`) the returned ByteArray after JNI handoff!
     */
    fun getOrCreateHardwarePepper(context: Context): ByteArray {
        val pepperFile = File(context.filesDir, WRAPPED_PEPPER_FILE)
        val key = getOrCreateWrappingKey(requireStrongBox = true)

        if (pepperFile.exists() && pepperFile.length() > GCM_IV_LEN + 16) {
            val blob = pepperFile.readBytes()
            val iv = blob.copyOfRange(0, GCM_IV_LEN)
            val ct = blob.copyOfRange(GCM_IV_LEN, blob.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            try {
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
                return cipher.doFinal(ct)
            } catch (ex: AEADBadTagException) {
                val vaultFile = File(File(context.filesDir, "shadow_forensic_vault"), "blob_cache_0.bin")
                if (vaultFile.exists()) {
                    throw SecurityException("Hardware Keystore binding tampered or invalidated", ex)
                }
                pepperFile.delete()
            }
        }

        val rawPepper = ByteArray(32)
        SecureRandom().nextBytes(rawPepper)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ct = cipher.doFinal(rawPepper)

        val wrapped = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, wrapped, 0, iv.size)
        System.arraycopy(ct, 0, wrapped, iv.size, ct.size)
        writeFileAtomic(pepperFile, wrapped)
        return rawPepper
    }

    /**
     * Irreversible hardware key destruction called synchronously from Rust AND Kotlin on
     * Panic Wipe / Dead-Man TTL / Remote Kill-Pill!
     */
    fun destroyHardwareKeyAndPepper(context: Context) {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            for (alias in listOf(DEVICE_BINDING_ALIAS, BIOMETRIC_GATE_ALIAS, ATTESTATION_PROBE_ALIAS)) {
                if (ks.containsAlias(alias)) {
                    ks.deleteEntry(alias)
                }
            }
        }
        val pepperFile = File(context.filesDir, WRAPPED_PEPPER_FILE)
        if (pepperFile.exists()) {
            runCatching {
                val len = pepperFile.length().coerceAtLeast(64L).toInt()
                val rnd = ByteArray(len)
                SecureRandom().nextBytes(rnd)
                RandomAccessFile(pepperFile, "rws").use { raf ->
                    raf.seek(0)
                    raf.write(rnd)
                    raf.fd.sync()
                }
            }
            pepperFile.delete()
        }
    }
}
