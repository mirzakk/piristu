package org.shadow.app.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import org.shadow.app.runBestEffort

/**
 * Prevents clipboard spying: marks copied text sensitive (hiding OS clipboard overlay),
 * automatically scrubs the clipboard after 30 seconds, and supports immediate wipe on
 * Lock or Emergency Panic Wipe (`clearNow`).
 */
object ClipboardGuard {
    private const val AUTO_WIPE_MS = 30_000L
    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingClear: Runnable? = null

    fun copySensitive(context: Context, label: String, secretText: String) {
        val appCtx = context.applicationContext
        val clipboard = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val clip = ClipData.newPlainText(label, secretText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)

        mainHandler.post {
            pendingClear?.let { mainHandler.removeCallbacks(it) }
            val clearTask = Runnable {
                pendingClear = null
                val mgr = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@Runnable
                clearClipboardInternal(mgr)
            }
            pendingClear = clearTask
            mainHandler.postDelayed(clearTask, AUTO_WIPE_MS)
        }
    }

    /** Immediately scrub clipboard (invoked on Vault Lock & Panic Wipe!). */
    fun clearNow(context: Context) {
        val appCtx = context.applicationContext
        mainHandler.post {
            pendingClear?.let { mainHandler.removeCallbacks(it) }
            pendingClear = null
            val clipboard = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@post
            clearClipboardInternal(clipboard)
        }
    }

    private fun clearClipboardInternal(clipboard: ClipboardManager) {
        runBestEffort { clipboard.clearPrimaryClip() }
    }
}
