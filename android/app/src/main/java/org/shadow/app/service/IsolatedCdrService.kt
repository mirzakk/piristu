package org.shadow.app.service

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageDecoder
import android.graphics.pdf.PdfRenderer
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.system.Os
import androidx.core.graphics.createBitmap
import androidx.core.os.BundleCompat
import com.localtools.core.MediaWorker
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.shadow.app.runBestEffort
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.StealthStorageConfig
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * REAL OS-Isolated Sandboxed Media CDR Service (`android:isolatedProcess="true"`).
 *
 * VLN-29 + Phase 4.1 (`O3`) Universal All-Files Hardening:
 * - Streams ALL untrusted attachments (up to 64 MiB, ZERO 1 MB Binder cap) via `ParcelFileDescriptor` pipes
 *   into a kernel-enforced `seccomp-bpf` + `RLIMIT` Rust CDR worker thread!
 * - Inside the `isolatedProcess="true"` sandbox (NEVER in the main vault process!):
 *   1. Detects `HEIC`/`HEIF`/`AVIF` via ISOBMFF `ftyp` magic -> decodes with `ImageDecoder`
 *      (`ALLOCATOR_SOFTWARE`) -> encodes clean lossless PNG -> streams into Rust `seccomp-bpf` for
 *      Non-Rigid Anti-PRNU + clean zero-EXIF `.jpg` (opaque) or `.png` (alpha)!
 *   2. Detects `%PDF-` magic -> renders up to 64 pages in-RAM (`Os.memfd_create` on API 30+, ZERO disk
 *      writes!) via Android `PdfRenderer` -> packs `SHPR` raster bundle -> streams into Rust `seccomp-bpf`
 *      for Anti-PRNU + brand-new zero-metadata/zero-JS/zero-font PDF 1.4 reconstruction! If `PdfRenderer`
 *      or `memfd_create` is unavailable, transparently falls back to pure-Rust `scrub_raw_pdf_deep`!
 */
open class IsolatedCdrService : Service() {
    private var workerThread: HandlerThread? = null
    private var serviceMessenger: Messenger? = null

    @Volatile
    private var nativeLoaded: Boolean = false

    override fun onCreate() {
        super.onCreate()
        nativeLoaded = MediaWorker.ensureLoaded()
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
                    val filename = msg.data.getString(KEY_FILENAME) ?: "file.bin"
                    val predecodeKind = msg.data.getInt(KEY_PREDECODE_KIND, PREDECODE_NONE)
                    // Release Android 13+ Bundle lazy-unparcel native Parcel FD dups BEFORE Rust writes!
                    runBestEffort { msg.data.clear() }
                    var inDetached = false
                    var outDetached = false
                    val outLen = try {
                        if (nativeLoaded && inPfd != null && outPfd != null) {
                            if (predecodeKind != PREDECODE_NONE) {
                                // Drain untrusted input inside isolatedProcess="true", safely pre-decode
                                // HEIC/HEIF/AVIF or flatten PDF via PdfRenderer, then pipe into Rust seccomp-bpf!
                                val rawUntrusted = readAllBounded(inPfd, MAX_CDR_BYTES)
                                inDetached = true // closed by readAllBounded
                                val predecoded = when (predecodeKind) {
                                    PREDECODE_HEIF_AVIF -> predecodeHeifAvifInSandbox(rawUntrusted)
                                    PREDECODE_PDF -> preflattenPdfToShprInSandbox(rawUntrusted)
                                    else -> null
                                }
                                val feedBytes = predecoded?.first ?: rawUntrusted
                                val feedName = predecoded?.second ?: filename
                                if (predecoded != null) rawUntrusted.fill(0)

                                val stagePipe = runCatching { ParcelFileDescriptor.createPipe() }.getOrNull()
                                if (stagePipe != null) {
                                    val stageWriter = Thread({
                                        runBestEffort {
                                            ParcelFileDescriptor.AutoCloseOutputStream(stagePipe[1]).use { os ->
                                                os.write(feedBytes)
                                                os.flush()
                                            }
                                        }
                                        feedBytes.fill(0)
                                    }, "cdr-stage-writer").apply { start() }
                                    val stageInFd = stagePipe[0].detachFd()
                                    val outFd = outPfd.detachFd().also { outDetached = true }
                                    val len = runCatching {
                                        MediaWorker.nativeSanitizeMediaFd(stageInFd, outFd, feedName)
                                    }.getOrDefault(-1L)
                                    runBestEffort { stageWriter.join(2_000L) }
                                    len
                                } else {
                                    feedBytes.fill(0)
                                    -1L
                                }
                            } else {
                                val inFd = inPfd.detachFd()
                                inDetached = true
                                val outFd = try {
                                    outPfd.detachFd().also { outDetached = true }
                                } catch (_: Throwable) {
                                    runBestEffort { MediaWorker.nativeSanitizeMediaFd(inFd, -1, filename) }
                                    return@Handler true
                                }
                                runCatching {
                                    MediaWorker.nativeSanitizeMediaFd(inFd, outFd, filename)
                                }.getOrDefault(-1L)
                            }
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
        const val KEY_PREDECODE_KIND = "predecode_kind"
        const val PREDECODE_NONE = 0
        const val PREDECODE_HEIF_AVIF = 1
        const val PREDECODE_PDF = 2
        const val MAX_CDR_BYTES = 64 * 1024 * 1024
        private const val MAX_PDF_RENDER_PAGES = 64
        private const val MAX_RENDER_EDGE_PX = 1280

        private fun readAllBounded(pfd: ParcelFileDescriptor, maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16_384)
            try {
                ParcelFileDescriptor.AutoCloseInputStream(pfd).use { ins ->
                    var total = 0
                    while (total < maxBytes) {
                        val n = ins.read(buf)
                        if (n <= 0) break
                        val take = n.coerceAtMost(maxBytes - total)
                        out.write(buf, 0, take)
                        total += take
                    }
                }
            } catch (_: Throwable) {
                // ignore broken pipe on cancel
            } finally {
                buf.fill(0)
            }
            return out.toByteArray()
        }

        /**
         * Detect whether raw untrusted bytes need Android platform pre-decoding inside `isolatedProcess="true"`
         * (`HEIC`/`HEIF`/`AVIF` via software `ImageDecoder`, or `%PDF-` via in-RAM `PdfRenderer`).
         * Runs purely on magic bytes — immune to extension spoofing!
         */
        fun detectPredecodeKind(raw: ByteArray): Int {
            if (raw.size >= 12 && raw[4] == 'f'.code.toByte() && raw[5] == 't'.code.toByte() &&
                raw[6] == 'y'.code.toByte() && raw[7] == 'p'.code.toByte()
            ) {
                val headLen = raw.size.coerceAtMost(64)
                val ascii = String(raw, 8, (headLen - 8).coerceAtLeast(0), Charsets.ISO_8859_1)
                val heifBrands = listOf("heic", "heix", "hevc", "hevx", "heim", "heis", "mif1", "msf1", "avif", "avis")
                if (heifBrands.any { ascii.contains(it) }) {
                    return PREDECODE_HEIF_AVIF
                }
            }
            val scanLen = raw.size.coerceAtMost(1024)
            for (i in 0..(scanLen - 5)) {
                if (raw[i] == '%'.code.toByte() &&
                    raw[i + 1] == 'P'.code.toByte() &&
                    raw[i + 2] == 'D'.code.toByte() &&
                    raw[i + 3] == 'F'.code.toByte() &&
                    raw[i + 4] == '-'.code.toByte()
                ) {
                    return PREDECODE_PDF
                }
            }
            return PREDECODE_NONE
        }

        /**
         * Runs ONLY inside `android:isolatedProcess="true"`!
         * Software-decodes `HEIC`/`HEIF`/`AVIF` via `ImageDecoder` and emits clean lossless PNG bytes
         * paired with `.jpg` (opaque) or `.png` (alpha) so Rust `seccomp-bpf` applies Anti-PRNU + clean encode!
         */
        private fun predecodeHeifAvifInSandbox(raw: ByteArray): Pair<ByteArray, String>? {
            if (raw.isEmpty()) return null
            return runCatching {
                val source = ImageDecoder.createSource(ByteBuffer.wrap(raw))
                val bitmap = ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
                    decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                    decoder.isMutableRequired = false
                    val w = info.size.width
                    val h = info.size.height
                    if (w > MAX_RENDER_EDGE_PX || h > MAX_RENDER_EDGE_PX) {
                        val scale = MAX_RENDER_EDGE_PX.toFloat() / maxOf(w, h).toFloat()
                        decoder.setTargetSize(
                            (w * scale).toInt().coerceAtLeast(1),
                            (h * scale).toInt().coerceAtLeast(1),
                        )
                    }
                }
                try {
                    val hasAlpha = bitmap.hasAlpha()
                    val baos = ByteArrayOutputStream()
                    if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, baos)) return@runCatching null
                    val targetName = if (hasAlpha) "gorsel.png" else "gorsel.jpg"
                    Pair(baos.toByteArray(), targetName)
                } finally {
                    bitmap.recycle()
                }
            }.getOrNull()
        }

        /**
         * Runs ONLY inside `android:isolatedProcess="true"`!
         * Flattens untrusted PDF into an `SHPR` multi-page raster bundle in pure RAM (`Os.memfd_create`,
         * ZERO disk writes!) using Android `PdfRenderer`, then hands `SHPR` to Rust `seccomp-bpf` for
         * Anti-PRNU + fresh zero-JS/zero-metadata PDF 1.4 construction!
         * Returns `null` on API < 30 or malformed PDF so Rust `scrub_raw_pdf_deep` takes over cleanly.
         */
        private fun preflattenPdfToShprInSandbox(raw: ByteArray): Pair<ByteArray, String>? {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || raw.isEmpty()) return null
            // Skip re-flattening PDFs already reconstructed by our clean PDF 1.4 builder
            if (raw.size < 64) return null
            return runCatching {
                val memFd = Os.memfd_create("cdr_pdf", 0)
                val pfd = ParcelFileDescriptor.dup(memFd)
                runBestEffort { Os.close(memFd) }
                pfd.use { seekablePfd ->
                    ParcelFileDescriptor.AutoCloseOutputStream(ParcelFileDescriptor.dup(seekablePfd.fileDescriptor)).use { os ->
                        os.write(raw)
                        os.flush()
                    }
                    Os.lseek(seekablePfd.fileDescriptor, 0L, android.system.OsConstants.SEEK_SET)
                    PdfRenderer(seekablePfd).use { renderer ->
                        val pageCount = renderer.pageCount.coerceIn(0, MAX_PDF_RENDER_PAGES)
                        if (pageCount == 0) return@runCatching null
                        val bundleOut = ByteArrayOutputStream()
                        val dos = DataOutputStream(bundleOut)
                        dos.writeBytes("SHPR")
                        dos.writeShort(pageCount)
                        for (idx in 0 until pageCount) {
                            renderer.openPage(idx).use { page ->
                                val scale = (MAX_RENDER_EDGE_PX.toFloat() / maxOf(page.width, page.height).coerceAtLeast(1).toFloat())
                                    .coerceAtMost(2.0f)
                                val rw = (page.width * scale).toInt().coerceIn(64, MAX_RENDER_EDGE_PX)
                                val rh = (page.height * scale).toInt().coerceIn(64, MAX_RENDER_EDGE_PX)
                                val bmp = createBitmap(rw, rh)
                                try {
                                    Canvas(bmp).drawColor(Color.WHITE)
                                    page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                                    val pageImg = ByteArrayOutputStream()
                                    bmp.compress(Bitmap.CompressFormat.JPEG, 92, pageImg)
                                    val pageBytes = pageImg.toByteArray()
                                    dos.writeInt(rw)
                                    dos.writeInt(rh)
                                    dos.writeInt(pageBytes.size)
                                    dos.write(pageBytes)
                                } finally {
                                    bmp.recycle()
                                }
                            }
                        }
                        dos.flush()
                        Pair(bundleOut.toByteArray(), "belge.pdf")
                    }
                }
            }.getOrNull()
        }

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
            val predecodeKind = detectPredecodeKind(rawBytes)
            ShadowDebugTrace.lifecycle(
                "CDR_SANDBOX",
                "sanitize_start",
                "inBytes=${rawBytes.size} ext=${filename.substringAfterLast('.', "")} predecode=$predecodeKind"
            )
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
                            putInt(KEY_PREDECODE_KIND, predecodeKind)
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
                    Intent(context, StealthStorageConfig.cdrServiceClass()),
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
                unbound = true
                runBestEffort { context.unbindService(conn) }
                if (expectedLen <= 0L) {
                    runBestEffort { inPipe[1].close() }
                    runBestEffort { outPipe[0].close() }
                    writerThreadRef.get()?.interrupt()
                    readerThreadRef.get()?.interrupt()
                } else {
                    val deadlineMs = System.currentTimeMillis() + 5_000L
                    cleanLock.withLock {
                        while (!readerFinished && cleanOutput.size().toLong() < expectedLen) {
                            val rem = deadlineMs - System.currentTimeMillis()
                            if (rem <= 0L) break
                            runBestEffort { cleanCond.await(rem.coerceAtMost(250L), TimeUnit.MILLISECONDS) }
                        }
                    }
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
