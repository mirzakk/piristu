package org.shadow.app.security

import android.util.Log
import org.shadow.app.BuildConfig

/**
 * Debug-Only Structured Telemetry & Action/Lifecycle/JNI Tracer (`PiristuTrace`).
 *
 * SECURITY INVARIANTS:
 * - Strictly gated by `BuildConfig.DEBUG`: R8 eliminates every call site in Release APKs (ZERO log leakage).
 * - NEVER logs PINs, passphrases, plaintext messages, or cryptographic keys — ONLY structural action names,
 *   lifecycle transitions, JNI command latencies, plane/hop counts, and error codes.
 */
object ShadowDebugTrace {
    private val TAG: String get() = if (BuildConfig.IS_CHAMELEON) "LocalTrace" else "PiristuTrace"

    fun ui(screen: String, action: String, detail: String = "") {
        if (!BuildConfig.DEBUG || BuildConfig.IS_CHAMELEON) return
        val suffix = if (detail.isNotEmpty()) " | $detail" else ""
        try { Log.d(TAG, "UI [$screen] $action$suffix") } catch (_: Throwable) {}
    }

    fun lifecycle(component: String, event: String, detail: String = "") {
        if (!BuildConfig.DEBUG || BuildConfig.IS_CHAMELEON) return
        val suffix = if (detail.isNotEmpty()) " | $detail" else ""
        try { Log.i(TAG, "LIFECYCLE [$component] $event$suffix") } catch (_: Throwable) {}
    }

    fun jni(cmd: String, durationMs: Long, status: String, code: String = "") {
        if (!BuildConfig.DEBUG || BuildConfig.IS_CHAMELEON) return
        val err = if (code.isNotEmpty()) " code=$code" else ""
        try {
            if (status == "ok") {
                Log.d(TAG, "JNI cmd=$cmd status=ok ms=$durationMs")
            } else {
                Log.w(TAG, "JNI cmd=$cmd status=$status$err ms=$durationMs")
            }
        } catch (_: Throwable) {}
    }

    fun net(plane: String, event: String, detail: String = "") {
        if (!BuildConfig.DEBUG || BuildConfig.IS_CHAMELEON) return
        val suffix = if (detail.isNotEmpty()) " | $detail" else ""
        try { Log.i(TAG, "NET [$plane] $event$suffix") } catch (_: Throwable) {}
    }

    fun bestEffortCatch(site: String, throwable: Throwable) {
        if (!BuildConfig.DEBUG || BuildConfig.IS_CHAMELEON) return
        try {
            Log.w(TAG, "BEST_EFFORT_CAUGHT [$site] ${throwable.javaClass.simpleName}: ${throwable.message}")
        } catch (_: Throwable) {}
    }
}
