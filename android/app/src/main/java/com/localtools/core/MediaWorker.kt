package com.localtools.core

import org.shadow.app.BuildConfig

/**
 * Neutral isolated-process JNI worker class bound via `JNI_OnLoad` (`RegisterNatives`) for
 * `seccomp-bpf` jailed media Content Disarm & Reconstruction (CDR).
 */
object MediaWorker {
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
    external fun nativeSanitizeMediaFd(inputFd: Int, outputFd: Int, filename: String): Long
}
