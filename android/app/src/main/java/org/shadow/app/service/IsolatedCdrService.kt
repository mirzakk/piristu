package org.shadow.app.service

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import androidx.core.os.BundleCompat
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import org.shadow.app.runBestEffort
import org.shadow.app.security.ShadowDebugTrace

/**
 * REAL OS-Isolated Sandboxed Media CDR Service (`android:isolatedProcess="true"`).
 *
 * VLN-29 FIX: Uses `ParcelFileDescriptor.createPipe()` FD streaming (`nativeSanitizeMediaFd`)
 * eliminating the 1 MB Android Binder transaction cap! Supports arbitrary multi-megabyte photos,
 * MP4 videos, and attachments (up to 64 MiB) inside an ephemeral unprivileged UID with ZERO
 * filesystem, ZERO network, and ZERO vault-key privileges!
 */
class IsolatedCdrService : Service() {
    private var workerThread: HandlerThread? = null
    private var serviceMessenger: Messenger? = null
    @Volatile
    private var nativeLoaded: Boolean = false

    override fun onCreate() {
        super.onCreate()
        nativeLoaded = runCatching {
            System.loadLibrary("shadow_ffi")
            true
        }.getOrDefault(false)
        ShadowDebugTrace.lifecycle("CDR_SANDBOX", "onCreate", "nativeLoaded=$nativeLoaded")
        val ht = HandlerThread("isolated-cdr-worker").apply { start() }
        workerThread = ht
        serviceMessenger = Messenger(Handler(ht.looper) { msg ->
            when (msg.what) {
                MSG_SANITIZE_MEDIA_FD -> {
                    msg.data.classLoader = ParcelFileDescriptor::class.java.classLoader
                    val inPfd = BundleCompat.getParcelable(
                        msg.data,
                        KEY_INPUT_FD,
                        ParcelFileDescriptor::class.java
                    )
                    val outPfd = BundleCompat.getParcelable(
                        msg.data,
                        KEY_OUTPUT_FD,
                        ParcelFileDescriptor::class.java
                    )
                    val filename = msg.data.getString(KEY_FILENAME) ?: "file.png"
                    // Release Android 13+ Bundle lazy-unparcel native Parcel FD dups BEFORE Rust writes!
                    runBestEffort { msg.data.clear() }
                    var inDetached = false
                    var outDetached = false
                    val outLen = try {
                        if (nativeLoaded && inPfd != null && outPfd != null) {
                            val inFd = inPfd.detachFd()
                            inDetached = true
                            val outFd = try {
                                outPfd.detachFd().also { outDetached = true }
                            } catch (_: Throwable) {
                                // Transfer ownership of already-detached input FD to native close-on-error path!
                                runBestEffort { nativeSanitizeMediaFd(inFd, -1, filename) }
                                return@Handler true
                            }
                            runCatching {
                                nativeSanitizeMediaFd(inFd, outFd, filename)
                            }.getOrDefault(-1L)
                        } else {
                            -1L
                        }
                    } finally {
                        if (!inDetached) runBestEffort { inPfd?.close() }
                        if (!outDetached) runBestEffort { outPfd?.close() }
                    }
                    val reply = Message.obtain(null, MSG_SANITIZE_FD_RESULT).apply {
                        data = Bundle().apply { putLong(KEY_RESULT_LEN, outLen) }
                    }
                    runBestEffort { msg.replyTo?.send(reply) }
                    // Recycle isolated sandbox process after each untrusted media parse!
                    stopSelf()
                }
            }
            true
        })
    }

    override fun onBind(intent: Intent?): IBinder? = serviceMessenger?.binder

    override fun onDestroy() {
        workerThread?.quitSafely()
        workerThread = null
        super.onDestroy()
    }

    companion object {
        const val MSG_SANITIZE_MEDIA_FD = 3
        const val MSG_SANITIZE_FD_RESULT = 4
        const val KEY_FILENAME = "filename"
        const val KEY_INPUT_FD = "input_fd"
        const val KEY_OUTPUT_FD = "output_fd"
        const val KEY_RESULT_LEN = "result_len"
        const val MAX_CDR_BYTES = 64 * 1024 * 1024

        @JvmStatic
        private external fun nativeSanitizeMediaFd(inputFd: Int, outputFd: Int, filename: String): Long

        /**
         * Stream arbitrary untrusted media bytes (up to 64 MiB, ZERO 1 MB Binder cap!) into the
         * `isolatedProcess="true"` sandbox via `ParcelFileDescriptor` pipes for Pegasus-resistant CDR!
         */
        suspend fun sanitizeInIsolatedSandbox(
            context: Context,
            rawBytes: ByteArray,
            filename: String,
            timeoutMs: Long = 30_000L,
        ): ByteArray? = withContext(Dispatchers.IO) {
            if (rawBytes.isEmpty() || rawBytes.size > MAX_CDR_BYTES) {
                ShadowDebugTrace.lifecycle("CDR_SANDBOX", "reject_size", "bytes=${rawBytes.size}")
                return@withContext null
            }
            ShadowDebugTrace.lifecycle("CDR_SANDBOX", "sanitize_start", "inBytes=${rawBytes.size} ext=${filename.substringAfterLast('.', "")}")
            val inPipe = runCatching { ParcelFileDescriptor.createPipe() }.getOrNull()
                ?: return@withContext null
            val outPipe = runCatching { ParcelFileDescriptor.createPipe() }.getOrNull()
            if (outPipe == null) {
                runBestEffort { inPipe[0].close() }
                runBestEffort { inPipe[1].close() }
                return@withContext null
            }

            val resultLenDeferred = CompletableDeferred<Long>()
            val replyThread = HandlerThread("cdr-client-reply").apply { start() }
            val replyMessenger = Messenger(Handler(replyThread.looper) { msg ->
                if (msg.what == MSG_SANITIZE_FD_RESULT) {
                    resultLenDeferred.complete(msg.data.getLong(KEY_RESULT_LEN, -1L))
                }
                true
            })

            val writerThreadRef = AtomicReference<Thread?>(null)
            val readerThreadRef = AtomicReference<Thread?>(null)
            val cleanLock = ReentrantLock()
            val cleanCond = cleanLock.newCondition()
            val cleanOutput = ByteArrayOutputStream()
            var readerFinished = false
            var unbound = false

            val conn = object : ServiceConnection {
                override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                    val req = Message.obtain(null, MSG_SANITIZE_MEDIA_FD).apply {
                        replyTo = replyMessenger
                        data = Bundle().apply {
                            putParcelable(KEY_INPUT_FD, inPipe[0])
                            putParcelable(KEY_OUTPUT_FD, outPipe[1])
                            putString(KEY_FILENAME, filename)
                        }
                    }
                    val sent = runCatching { Messenger(service).send(req) }.isSuccess
                    // Close local copies of remote-owned pipe ends immediately after Binder transfer!
                    runBestEffort { inPipe[0].close() }
                    runBestEffort { outPipe[1].close() }
                    if (!sent) {
                        runBestEffort { inPipe[1].close() }
                        runBestEffort { outPipe[0].close() }
                        resultLenDeferred.complete(-1L)
                        return
                    }

                    writerThreadRef.set(Thread({
                        runBestEffort {
                            ParcelFileDescriptor.AutoCloseOutputStream(inPipe[1]).use { os ->
                                os.write(rawBytes)
                                os.flush()
                            }
                        }
                    }, "cdr-pipe-writer").apply { start() })

                    readerThreadRef.set(Thread({
                        val buf = ByteArray(16_384)
                        try {
                            ParcelFileDescriptor.AutoCloseInputStream(outPipe[0]).use { ins ->
                                var total = 0
                                while (total <= MAX_CDR_BYTES) {
                                    val n = ins.read(buf)
                                    if (n <= 0) break
                                    cleanLock.withLock {
                                        cleanOutput.write(buf, 0, n)
                                        cleanCond.signalAll()
                                    }
                                    total += n
                                }
                            }
                        } catch (_: Throwable) {
                            // Interrupted or pipe closed after exact expectedLen bytes received.
                        } finally {
                            buf.fill(0)
                            cleanLock.withLock {
                                readerFinished = true
                                cleanCond.signalAll()
                            }
                        }
                    }, "cdr-pipe-reader").apply { start() })
                }

                override fun onServiceDisconnected(name: ComponentName?) {
                    if (!resultLenDeferred.isCompleted) resultLenDeferred.complete(-1L)
                }

                override fun onBindingDied(name: ComponentName?) {
                    if (!resultLenDeferred.isCompleted) resultLenDeferred.complete(-1L)
                }

                override fun onNullBinding(name: ComponentName?) {
                    if (!resultLenDeferred.isCompleted) resultLenDeferred.complete(-1L)
                }
            }

            val bound = runCatching {
                context.bindService(
                    Intent(context, IsolatedCdrService::class.java),
                    conn,
                    Context.BIND_AUTO_CREATE
                )
            }.getOrDefault(false)

            if (!bound) {
                runBestEffort { inPipe[0].close() }
                runBestEffort { inPipe[1].close() }
                runBestEffort { outPipe[0].close() }
                runBestEffort { outPipe[1].close() }
                replyThread.quitSafely()
                return@withContext null
            }

            try {
                val expectedLen = withTimeoutOrNull(timeoutMs) { resultLenDeferred.await() } ?: -1L
                // Unbind isolated sandbox immediately so OS can tear down any Binder-duped FDs!
                unbound = true
                runBestEffort { context.unbindService(conn) }
                if (expectedLen <= 0L) {
                    runBestEffort { inPipe[1].close() }
                    runBestEffort { outPipe[0].close() }
                    writerThreadRef.get()?.interrupt()
                    readerThreadRef.get()?.interrupt()
                } else {
                    // Wait until reader drains exact `expectedLen` bytes OR sees EOF (eliminates Android 13
                    // Bundle lazy-parcel dup-FD 5-second EOF deadlock while staying strictly fail-closed!).
                    val deadlineMs = System.currentTimeMillis() + 5_000L
                    cleanLock.withLock {
                        while (!readerFinished && cleanOutput.size().toLong() < expectedLen) {
                            val rem = deadlineMs - System.currentTimeMillis()
                            if (rem <= 0L) break
                            runBestEffort { cleanCond.await(rem.coerceAtMost(250L), TimeUnit.MILLISECONDS) }
                        }
                    }
                    // Close read end once exact byte count arrived so readerThread exits promptly.
                    runBestEffort { outPipe[0].close() }
                }
                val wt = writerThreadRef.get()
                val rt = readerThreadRef.get()
                runBestEffort { wt?.join(if (expectedLen > 0L) 2_000L else 500L) }
                runBestEffort { rt?.join(1_500L) }
                val finalBytes: ByteArray? = cleanLock.withLock {
                    if (expectedLen > 0L && cleanOutput.size().toLong() == expectedLen) {
                        cleanOutput.toByteArray()
                    } else {
                        null
                    }
                }
                if (finalBytes != null) {
                    ShadowDebugTrace.lifecycle("CDR_SANDBOX", "sanitize_ok", "outBytes=$expectedLen")
                    finalBytes
                } else {
                    val got = cleanLock.withLock { cleanOutput.size() }
                    ShadowDebugTrace.lifecycle("CDR_SANDBOX", "sanitize_fail", "expectedLen=$expectedLen got=$got")
                    null
                }
            } finally {
                runBestEffort { inPipe[0].close() }
                runBestEffort { inPipe[1].close() }
                runBestEffort { outPipe[0].close() }
                runBestEffort { outPipe[1].close() }
                writerThreadRef.get()?.interrupt()
                readerThreadRef.get()?.interrupt()
                if (!unbound) runBestEffort { context.unbindService(conn) }
                replyThread.quitSafely()
            }
        }
    }
}
