package org.shadow.app.ui.components

import org.shadow.app.ui.trEnNow

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.service.IsolatedCdrService
import java.util.concurrent.Executors
import android.graphics.Matrix
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * REAL Live CameraX + ZXing ISO-18004 QR Scanner Overlay (ZERO GMS / ZERO Gallery Access).
 * Supports single-shot pairing URIs (`shadow://invite/...`, `shadow://group-join/...`) AND
 * continuous multi-frame Air-Gap Optical Fountain-QR droplet ingestion (`continuousMode = true`).
 */
@Composable
fun QrCodeScannerOverlay(
    title: String,
    continuousMode: Boolean = false,
    statusSubtitle: String? = null,
    onQrScanned: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        hasCameraPermission = it
    }
    LaunchedEffect(Unit) {
        if (!hasCameraPermission) permLauncher.launch(Manifest.permission.CAMERA)
    }

    val analyzerExecutor = remember { Executors.newSingleThreadExecutor() }
    val deliveredOnce = remember { AtomicBoolean(false) }
    val disposed = remember { AtomicBoolean(false) }
    val cameraProviderRef = remember { AtomicReference<ProcessCameraProvider?>(null) }
    val analysisRef = remember { AtomicReference<ImageAnalysis?>(null) }
    val lastDeliveredUri = remember { AtomicReference<String?>(null) }
    val multipartAssembler = remember { SecureMediaAndNfcManager.QrMultipartAssembler() }
    var multipartStatus by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            disposed.set(true)
            runCatching { analysisRef.getAndSet(null)?.clearAnalyzer() }
            runCatching { cameraProviderRef.getAndSet(null)?.unbindAll() }
            analyzerExecutor.shutdown()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black),
    ) {
        if (hasCameraPermission) {
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    val previewView = PreviewView(ctx)
                    val providerFuture = ProcessCameraProvider.getInstance(ctx)
                    providerFuture.addListener({
                        if (disposed.get()) return@addListener
                        val provider = runCatching { providerFuture.get() }.getOrNull() ?: return@addListener
                        if (disposed.get()) return@addListener
                        cameraProviderRef.set(provider)
                        val preview = Preview.Builder().build().also {
                            it.surfaceProvider = previewView.surfaceProvider
                        }
                        val analysis = ImageAnalysis.Builder()
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .build()
                        analysisRef.set(analysis)
                        analysis.setAnalyzer(analyzerExecutor) { proxy: ImageProxy ->
                            try {
                                val plane = proxy.planes.firstOrNull()
                                if (plane != null && !disposed.get()) {
                                    val buf = plane.buffer
                                    val bytes = ByteArray(buf.remaining())
                                    try {
                                        buf.get(bytes)
                                        val decoded = SecureMediaAndNfcManager.decodeQrFromLumaBytes(
                                            bytes,
                                            proxy.width,
                                            proxy.height,
                                            plane.rowStride,
                                        )
                                        if (!decoded.isNullOrBlank()) {
                                            if (continuousMode) {
                                                if (lastDeliveredUri.getAndSet(decoded) != decoded) {
                                                    previewView.post { onQrScanned(decoded) }
                                                }
                                            } else if (decoded.startsWith("shadow-qr-part://")) {
                                                val assembled = multipartAssembler.ingest(decoded)
                                                val (got, total) = multipartAssembler.progress()
                                                previewView.post {
                                                    multipartStatus = if (assembled != null) {
                                                        trEnNow("Tamamlandı!", "Complete!")
                                                    } else {
                                                        trEnNow("PQ-QR taranıyor: $got / $total", "Scanning PQ-QR: $got / $total")
                                                    }
                                                }
                                                if (assembled != null && deliveredOnce.compareAndSet(false, true)) {
                                                    previewView.post { onQrScanned(assembled) }
                                                }
                                            } else if (deliveredOnce.compareAndSet(false, true)) {
                                                previewView.post { onQrScanned(decoded) }
                                            }
                                        }
                                    } finally {
                                        bytes.fill(0)
                                    }
                                }
                            } finally {
                                proxy.close()
                            }
                        }
                        runCatching {
                            provider.unbindAll()
                            provider.bindToLifecycle(
                                lifecycleOwner,
                                CameraSelector.DEFAULT_BACK_CAMERA,
                                preview,
                                analysis
                            )
                        }
                    }, ContextCompat.getMainExecutor(ctx))
                    previewView
                },
            )
        } else {
            Column(
                modifier = Modifier
                    .align(Alignment.Center)
                    .padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(trEnNow("Kamera izni gerekli", "Camera permission required"), color = Color.White, fontWeight = FontWeight.Bold)
                Button(onClick = { permLauncher.launch(Manifest.permission.CAMERA) }) {
                    Text(trEnNow("Kamera İzni Ver", "Grant Camera Permission"))
                }
            }
        }

        // Top Bar Overlay
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color.Black.copy(alpha = 0.55f))
                .padding(horizontal = 12.dp, vertical = 18.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, color = Color.White, fontWeight = FontWeight.Bold)
                val sub = multipartStatus ?: statusSubtitle
                if (!sub.isNullOrBlank()) {
                    Text(sub, color = Color(0xFF34D399), style = MaterialTheme.typography.bodySmall)
                }
            }
            IconButton(onClick = onDismiss) {
                Icon(Icons.Rounded.Close, contentDescription = trEnNow("Kapat", "Close"), tint = Color.White)
            }
        }
    }
}

/**
 * Zero-Disk RAM-Only Camera + Interactive Face/Badge Redaction Brush!
 * Captures strictly to in-memory `Bitmap` (NEVER writes to DCIM/MediaStore), lets user drag
 * solid black redaction boxes over sensitive regions, sanitizes through `IsolatedCdrService`
 * sandbox, and returns clean PNG bytes!
 */
@Composable
fun RamCameraRedactionOverlay(
    onExportSanitizedPng: (bytes: ByteArray, filename: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        hasCameraPermission = it
    }
    LaunchedEffect(Unit) {
        if (!hasCameraPermission) permLauncher.launch(Manifest.permission.CAMERA)
    }

    var capturedBitmap by remember { mutableStateOf<Bitmap?>(null) }
    val redactionBoxes = remember { mutableStateListOf<FloatArray>() }
    var activeDragStart by remember { mutableStateOf<Offset?>(null) }
    var activeDragEnd by remember { mutableStateOf<Offset?>(null) }
    var canvasSize by remember { mutableStateOf(IntSize(1, 1)) }
    val imageCapture = remember { ImageCapture.Builder().build() }
    val captureExecutor = remember { Executors.newSingleThreadExecutor() }
    val cameraProviderRef = remember { AtomicReference<ProcessCameraProvider?>(null) }
    val disposed = remember { AtomicBoolean(false) }

    LaunchedEffect(capturedBitmap != null) {
        if (capturedBitmap != null) {
            runCatching { cameraProviderRef.get()?.unbindAll() }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            disposed.set(true)
            runCatching { cameraProviderRef.getAndSet(null)?.unbindAll() }
            captureExecutor.shutdown()
            val old = capturedBitmap
            capturedBitmap = null
            if (old != null) {
                runCatching { if (!old.isRecycled) old.recycle() }
            }
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black),
    ) {
        val bmp = capturedBitmap
        if (bmp == null || bmp.isRecycled) {
            if (hasCameraPermission) {
                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { ctx ->
                        val previewView = PreviewView(ctx)
                        val providerFuture = ProcessCameraProvider.getInstance(ctx)
                        providerFuture.addListener({
                            if (disposed.get() || capturedBitmap != null) return@addListener
                            val provider = runCatching { providerFuture.get() }.getOrNull() ?: return@addListener
                            if (disposed.get() || capturedBitmap != null) return@addListener
                            cameraProviderRef.set(provider)
                            val preview = Preview.Builder().build().also {
                                it.surfaceProvider = previewView.surfaceProvider
                            }
                            runCatching {
                                provider.unbindAll()
                                provider.bindToLifecycle(
                                    lifecycleOwner,
                                    CameraSelector.DEFAULT_BACK_CAMERA,
                                    preview,
                                    imageCapture
                                )
                            }
                        }, ContextCompat.getMainExecutor(ctx))
                        previewView
                    },
                )
                Button(
                    onClick = {
                        imageCapture.takePicture(
                            captureExecutor,
                            object : ImageCapture.OnImageCapturedCallback() {
                                override fun onCaptureSuccess(image: ImageProxy) {
                                    try {
                                        val buf = image.planes.firstOrNull()?.buffer
                                        if (buf != null) {
                                            val jpegBytes = ByteArray(buf.remaining())
                                            val decoded = try {
                                                buf.get(jpegBytes)
                                                BitmapFactory.decodeByteArray(
                                                    jpegBytes,
                                                    0,
                                                    jpegBytes.size
                                                )
                                            } finally {
                                                jpegBytes.fill(0)
                                            }
                                            if (decoded != null) {
                                                val rot = image.imageInfo.rotationDegrees
                                                val finalBmp = if (rot != 0) {
                                                    val m = Matrix().apply { postRotate(rot.toFloat()) }
                                                    val rotated = Bitmap.createBitmap(decoded, 0, 0, decoded.width, decoded.height, m, true)
                                                    if (rotated !== decoded) {
                                                        decoded.recycle()
                                                    }
                                                    rotated
                                                } else {
                                                    decoded
                                                }
                                                ContextCompat.getMainExecutor(context).execute {
                                                    if (disposed.get()) {
                                                        runCatching { if (!finalBmp.isRecycled) finalBmp.recycle() }
                                                    } else {
                                                        val old = capturedBitmap
                                                        capturedBitmap = finalBmp
                                                        if (old != null && old !== finalBmp) {
                                                            runCatching { if (!old.isRecycled) old.recycle() }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } finally {
                                        image.close()
                                    }
                                }

                                override fun onError(exception: ImageCaptureException) {}
                            }
                        )
                    },
                    shape = CircleShape,
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = 36.dp)
                        .size(72.dp),
                ) {
                    Icon(Icons.Rounded.CameraAlt, contentDescription = trEnNow("Çek", "Capture"), modifier = Modifier.size(32.dp))
                }
            }
        } else {
            // Interactive Redaction Brush Canvas over RAM Bitmap
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(top = 64.dp, bottom = 96.dp)
                    .onSizeChanged { canvasSize = it }
                    .pointerInput(Unit) {
                        detectDragGestures(
                            onDragStart = { start ->
                                activeDragStart = start
                                activeDragEnd = start
                            },
                            onDrag = { change, _ ->
                                change.consume()
                                activeDragEnd = change.position
                            },
                            onDragEnd = {
                                val s = activeDragStart
                                val e = activeDragEnd
                                if (s != null && e != null && canvasSize.width > 0 && canvasSize.height > 0) {
                                    redactionBoxes.add(
                                        floatArrayOf(
                                            s.x / canvasSize.width,
                                            s.y / canvasSize.height,
                                            e.x / canvasSize.width,
                                            e.y / canvasSize.height,
                                        )
                                    )
                                }
                                activeDragStart = null
                                activeDragEnd = null
                            },
                        )
                    },
            ) {
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = trEnNow("Sansürlenecek fotoğraf", "Photo to redact"),
                    contentScale = ContentScale.FillBounds,
                    modifier = Modifier.fillMaxSize(),
                )
                Canvas(modifier = Modifier.fillMaxSize()) {
                    for (box in redactionBoxes) {
                        val x0 = minOf(box[0], box[2]) * size.width
                        val y0 = minOf(box[1], box[3]) * size.height
                        val x1 = maxOf(box[0], box[2]) * size.width
                        val y1 = maxOf(box[1], box[3]) * size.height
                        drawRect(Color.Black, Offset(x0, y0), Size(x1 - x0, y1 - y0))
                    }
                    val s = activeDragStart
                    val e = activeDragEnd
                    if (s != null && e != null) {
                        drawRect(
                            Color.Black.copy(alpha = 0.7f),
                            Offset(minOf(s.x, e.x), minOf(s.y, e.y)),
                            Size(kotlin.math.abs(e.x - s.x), kotlin.math.abs(e.y - s.y))
                        )
                    }
                }
            }

            // Bottom Redaction Controls
            Surface(
                color = Color.Black.copy(alpha = 0.78f),
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedButton(onClick = {
                        redactionBoxes.clear()
                        val old = capturedBitmap
                        capturedBitmap = null
                        if (old != null) {
                            ContextCompat.getMainExecutor(context).execute {
                                runCatching { if (!old.isRecycled) old.recycle() }
                            }
                        }
                    }) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEnNow("Yeniden Çek", "Retake"))
                    }
                    Button(
                        onClick = {
                            val boxesCopy = redactionBoxes.toList()
                            scope.launch {
                                val rawPng = withContext(Dispatchers.Default) {
                                    SecureMediaAndNfcManager.redactAndExportRamPng(bmp, boxesCopy)
                                }
                                // FAIL-CLOSED ISOLATED CDR (FAZ 4): NEVER fall back to raw unsanitized PNG!
                                val cleanPng = IsolatedCdrService.sanitizeInIsolatedSandbox(
                                    context,
                                    rawPng,
                                    "camera_redacted.png"
                                )
                                rawPng.fill(0)
                                if (cleanPng != null && cleanPng.isNotEmpty()) {
                                    onExportSanitizedPng(cleanPng, "camera_redacted.png")
                                } else {
                                    android.widget.Toast.makeText(
                                        context,
                                        trEnNow("Fotoğraf CDR güvenlik taramasından geçemedi", "Photo failed isolated CDR security sanitization"),
                                        android.widget.Toast.LENGTH_LONG
                                    ).show()
                                }
                            }
                        },
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Check, contentDescription = null)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEnNow("Temizle & Gönder", "Sanitize & Send"))
                    }
                }
            }
        }

        // Top Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color.Black.copy(alpha = 0.6f))
                .padding(horizontal = 12.dp, vertical = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = if (capturedBitmap == null) trEnNow("RAM Kamera (Galeriye Kaydetmez)", "RAM Camera (Never saves to Gallery)") else trEnNow("Yüzleri kapatmak için parmağınızla çizin", "Draw with your finger to redact faces"),
                color = Color.White,
                fontWeight = FontWeight.Bold,
            )
            IconButton(onClick = onDismiss) {
                Icon(Icons.Rounded.Close, contentDescription = trEnNow("Kapat", "Close"), tint = Color.White)
            }
        }
    }
}
