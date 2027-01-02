package com.localtools.core

import org.shadow.app.BuildConfig

/**
 * Neutral JNI entrypoint class bound dynamically at library load time via `JNI_OnLoad` (`RegisterNatives`).
 * Contains ZERO brand tokens (`shadow`/`piristu`) so Chameleon R8 builds achieve `ZERO_BRAND_LEAKS=0`
 * across DEX, Manifest, and ELF dynamic symbol tables (`llvm-nm -D` exports ONLY `JNI_OnLoad`/`JNI_OnUnload`).
 */
object CoreEngine {
    @Volatile
    private var loaded: Boolean = false

    fun ensureLoaded(): Boolean {
        if (loaded) return true
        return synchronized(this) {
            if (loaded) return@synchronized true
            val ok = runCatching {
                System.loadLibrary(BuildConfig.NATIVE_LIB_NAME)
                true
            }.getOrDefault(false)
            loaded = ok
            ok
        }
    }

    @JvmStatic
    external fun nativeDispatchJson(commandJson: String): String

    @JvmStatic
    external fun nativeRegisterHardwareKeyDestructor(runnable: Runnable): Boolean

    @JvmStatic
    external fun nativeUnlockVaultBytes(
        vaultDir: String,
        pinBytes: ByteArray,
        hardwarePepper: ByteArray,
        fastKdfDev: Boolean,
    ): String

    @JvmStatic
    external fun nativeUnlockVaultWithFido2Bytes(
        vaultDir: String,
        pinBytes: ByteArray,
        hardwarePepper: ByteArray,
        fido2Secret: ByteArray,
        fastKdfDev: Boolean,
    ): String

    @JvmStatic
    external fun nativeInitializeVaultBytes(
        vaultDir: String,
        realPin: ByteArray,
        duressPin: ByteArray,
        panicPin: ByteArray,
        hardwarePepper: ByteArray,
        fastKdfDev: Boolean,
    ): String

    @JvmStatic
    external fun nativeInitializeVault3SlotsBytes(
        vaultDir: String,
        realPin: ByteArray,
        duressPin: ByteArray,
        hiddenPin: ByteArray,
        panicPin: ByteArray,
        hardwarePepper: ByteArray,
        fido2Secret: ByteArray,
        deadmanTtlSecs: Long,
        fastKdfDev: Boolean,
    ): String

    @JvmStatic
    external fun nativeSendFileAttachmentBytes(
        conversationIdHex: String,
        rawBytes: ByteArray,
        filename: String,
        caption: String,
    ): String

    @JvmStatic
    external fun nativeDownloadAttachmentByMessageIdBytes(
        conversationIdHex: String,
        messageIdHex: String,
    ): ByteArray

    @JvmStatic
    external fun nativeRunIntegrityAuditJson(): String
}
