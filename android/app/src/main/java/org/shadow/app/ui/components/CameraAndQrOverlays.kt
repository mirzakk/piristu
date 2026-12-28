package org.shadow.app.ui.components

import org.shadow.app.ui.trEnNow

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.util.Size as AndroidSize
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.FocusMeteringAction
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.AspectRatioStrategy
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BrightnessMedium
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.FlashOff
import androidx.compose.material.icons.rounded.FlashOn
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.ZoomIn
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.shadow.app.hardware.SecureMediaAndNfcManager
import org.shadow.app.security.VaultSessionManager
import org.shadow.app.service.IsolatedCdrService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import org.shadow.app.runBestEffort

/**
 * Flagship CameraX + Multi-Pass ISO-18004 QR Scanner Overlay (ZERO GMS / ZERO Cloud):
 * - 1280x720 high-resolution CameraX `ImageAnalysis` + OEM-safe `rowStride`/`pixelStride` packing
 * - Continuous + Tap-to-Focus autofocus metering, 1x/2x optical/digital zoom, and Flashlight toggle
 * - Professional illuminated viewfinder with animated scan line + haptic feedback on lock
 * - Built-in "Scan from Gallery Image" (`RGBLuminanceSource` multi-pass) for QR screenshots
 * - Handles single static QR (`piristu://i/...`, `piristu://g/...`), legacy multi-part QR, AND
 *   continuous Air-Gap Optical Fountain-QR droplets (`continuousMode = true`).
 */
@Composable
fun QrCodeScannerOverlay(
    title: String,
    continuousMode: Boolean = false,
    statusSubtitle: String? = null,
    allowGalleryImport: Boolean = !continuousMode,
    onPasteLinkManually: (() -> Unit)? = null,
    onQrScanned: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        VaultSessionManager.markSystemPickerFinished()
        hasCameraPermission = it
    }
    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            VaultSessionManager.markSystemPickerLaunched()
            permLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    val analyzerExecutor = remember { Executors.newSingleThreadExecutor() }
    val deliveredOnce = remember { AtomicBoolean(false) }
    val disposed = remember { AtomicBoolean(false) }
    val cameraProviderRef = remember { AtomicReference<ProcessCameraProvider?>(null) }
    val analysisRef = remember { AtomicReference<ImageAnalysis?>(null) }
    val cameraRef = remember { AtomicReference<Camera?>(null) }
    val previewViewRef = remember { AtomicReference<PreviewView?>(null) }
    val lastDeliveredUri = remember { AtomicReference<String?>(null) }
    val multipartAssembler = remember { SecureMediaAndNfcManager.QrMultipartAssembler() }

    var multipartStatus by remember { mutableStateOf<String?>(null) }
    var feedbackBanner by remember { mutableStateOf<String?>(null) }
    var scanLocked by remember { mutableStateOf(false) }
    var torchEnabled by remember { mutableStateOf(false) }
    var hasFlash by remember { mutableStateOf(false) }
    var screenGlareMode by remember { mutableStateOf(false) }
    var zoomStep by remember { mutableIntStateOf(0) } // 0 = 1.0x, 1 = 1.6x, 2 = 2.2x
    var focusTapOffset by remember { mutableStateOf<Offset?>(null) }

    val galleryQrPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()
    ) { imageUri ->
        VaultSessionManager.markSystemPickerFinished()
        if (imageUri != null) {
            scope.launch {
                val decoded = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(imageUri)?.use { stream ->
                            SecureMediaAndNfcManager.decodeQrFromStreamBounded(stream)
                        }
                    }.getOrNull()
                }
                if (!decoded.isNullOrBlank()) {
                    if (decoded.startsWith("shadow-qr-part://") || decoded.startsWith("piristu-qr-part://")) {
                        val assembled = multipartAssembler.ingest(decoded)
                        val (got, total) = multipartAssembler.progress()
                        if (assembled != null) {
                            scanLocked = true
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            if (deliveredOnce.compareAndSet(false, true)) {
                                onQrScanned(assembled)
                            }
                        } else {
                            multipartStatus = trEnNow("Çoklu QR: $got / $total kare okundu", "Multi-part QR: $got / $total scanned")
                        }
                    } else {
                        val extracted = SecureMediaAndNfcManager.extractPairingUri(decoded)
                        if (extracted != null) {
                            scanLocked = true
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            if (deliveredOnce.compareAndSet(false, true)) {
                                onQrScanned(extracted)
                            }
                        } else {
                            feedbackBanner = trEnNow(
                                "Görseldeki QR kod geçerli bir Piristu daveti değil.",
                                "The QR code in this image is not a valid Piristu invite."
                            )
                        }
                    }
                } else {
                    feedbackBanner = trEnNow(
                        "Bu görselde okunabilir QR kod bulunamadı.",
                        "No readable QR code found in this image."
                    )
                }
            }
        }
    }

    // NOTE: Deliberately NO periodic AF/AE reset loop! Continuous Picture AF (`CONTINUOUS_PICTURE`)
    // stays tack-sharp without causing 3.5-second lens focus-hunting or exposure glare pumps.
    // Users can tap anywhere on the preview for instant spot focus + AE metering.

    LaunchedEffect(focusTapOffset) {
        if (focusTapOffset != null) {
            delay(900L)
            focusTapOffset = null
        }
    }

    LaunchedEffect(feedbackBanner) {
        if (feedbackBanner != null) {
            delay(3000L)
            feedbackBanner = null
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            disposed.set(true)
            runBestEffort { cameraRef.getAndSet(null)?.cameraControl?.enableTorch(false) }
            runBestEffort { analysisRef.getAndSet(null)?.clearAnalyzer() }
            runBestEffort { cameraProviderRef.getAndSet(null)?.unbindAll() }
            analyzerExecutor.shutdown()
        }
    }

    val scanAnimTransition = rememberInfiniteTransition(label = "qr_scan_line")
    val scanLineProgress by scanAnimTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2100, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "qr_scan_y",
    )

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black),
    ) {
        if (hasCameraPermission) {
            AndroidView(
                modifier = Modifier
                    .fillMaxSize()
                    .pointerInput(Unit) {
                        detectTapGestures { offset ->
                            focusTapOffset = offset
                            val cam = cameraRef.get()
                            val pv = previewViewRef.get()
                            if (cam != null && pv != null) {
                                runBestEffort {
                                    val pt = pv.meteringPointFactory.createPoint(offset.x, offset.y)
                                    val action = FocusMeteringAction.Builder(
                                        pt,
                                        FocusMeteringAction.FLAG_AF or FocusMeteringAction.FLAG_AE
                                    ).setAutoCancelDuration(4, TimeUnit.SECONDS).build()
                                    cam.cameraControl.startFocusAndMetering(action)
                                }
                            }
                        }
                    },
                factory = { ctx ->
                    val previewView = PreviewView(ctx).apply {
                        scaleType = PreviewView.ScaleType.FILL_CENTER
                        implementationMode = PreviewView.ImplementationMode.COMPATIBLE
                    }
                    previewViewRef.set(previewView)
                    val providerFuture = ProcessCameraProvider.getInstance(ctx)
                    providerFuture.addListener({
                        if (disposed.get()) return@addListener
                        val provider = runCatching { providerFuture.get() }.getOrNull() ?: return@addListener
                        if (disposed.get()) return@addListener
                        cameraProviderRef.set(provider)

                        val hdResolution = ResolutionSelector.Builder()
                            .setAspectRatioStrategy(AspectRatioStrategy.RATIO_16_9_FALLBACK_AUTO_STRATEGY)
                            .setResolutionStrategy(
                                ResolutionStrategy(
                                    AndroidSize(1280, 720),
                                    ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                                )
                            )
                            .build()

                        val preview = Preview.Builder()
                            .setResolutionSelector(hdResolution)
                            .build()
                            .also { it.surfaceProvider = previewView.surfaceProvider }

                        val analysis = ImageAnalysis.Builder()
                            .setResolutionSelector(hdResolution)
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .build()
                        analysisRef.set(analysis)

                        analysis.setAnalyzer(analyzerExecutor) { proxy: ImageProxy ->
                            try {
                                val plane = proxy.planes.firstOrNull()
                                if (plane != null && !disposed.get() && (continuousMode || !deliveredOnce.get())) {
                                    val buf = plane.buffer
                                    val bytes = ByteArray(buf.remaining())
                                    try {
                                        buf.get(bytes)
                                        val decoded = SecureMediaAndNfcManager.decodeQrFromLumaBytes(
                                            yBytes = bytes,
                                            width = proxy.width,
                                            height = proxy.height,
                                            rowStride = plane.rowStride,
                                            pixelStride = plane.pixelStride,
                                        )
                                        if (!decoded.isNullOrBlank()) {
                                            if (continuousMode) {
                                                if (lastDeliveredUri.getAndSet(decoded) != decoded) {
                                                    previewView.post {
                                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                                        onQrScanned(decoded)
                                                    }
                                                }
                                            } else if (decoded.startsWith("shadow-qr-part://") || decoded.startsWith("piristu-qr-part://")) {
                                                val assembled = multipartAssembler.ingest(decoded)
                                                val (got, total) = multipartAssembler.progress()
                                                previewView.post {
                                                    multipartStatus = if (assembled != null) {
                                                        trEnNow("Tamamlandı!", "Complete!")
                                                    } else {
                                                        trEnNow("Çoklu QR taranıyor: $got / $total", "Scanning multi-part QR: $got / $total")
                                                    }
                                                }
                                                if (assembled != null && deliveredOnce.compareAndSet(false, true)) {
                                                    previewView.post {
                                                        scanLocked = true
                                                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                                        onQrScanned(assembled)
                                                    }
                                                }
                                            } else {
                                                val extracted = SecureMediaAndNfcManager.extractPairingUri(decoded)
                                                if (extracted != null) {
                                                    if (deliveredOnce.compareAndSet(false, true)) {
                                                        previewView.post {
                                                            scanLocked = true
                                                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                                            onQrScanned(extracted)
                                                        }
                                                    }
                                                } else {
                                                    previewView.post {
                                                        feedbackBanner = trEnNow(
                                                            "Bu QR kod bir Piristu daveti değil — Piristu QR kodunu hizalayın.",
                                                            "Not a Piristu invite QR — align a Piristu QR code inside the frame."
                                                        )
                                                    }
                                                }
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
                        runBestEffort {
                            provider.unbindAll()
                            val cam = provider.bindToLifecycle(
                                lifecycleOwner,
                                CameraSelector.DEFAULT_BACK_CAMERA,
                                preview,
                                analysis
                            )
                            cameraRef.set(cam)
                            hasFlash = cam.cameraInfo.hasFlashUnit()
                            // Single gentle initial center AF lock without periodic hunting!
                            previewView.post {
                                if (previewView.width > 0 && previewView.height > 0) {
                                    runBestEffort {
                                        val pt = previewView.meteringPointFactory.createPoint(
                                            previewView.width / 2f,
                                            previewView.height / 2f,
                                        )
                                        val action = FocusMeteringAction.Builder(pt, FocusMeteringAction.FLAG_AF)
                                            .setAutoCancelDuration(5, TimeUnit.SECONDS)
                                            .build()
                                        cam.cameraControl.startFocusAndMetering(action)
                                    }
                                }
                            }
                        }
                    }, ContextCompat.getMainExecutor(ctx))
                    previewView
                },
            )

            // Crisp Dimmed Scrim + Glowing Rounded Viewfinder Brackets + Animated Scan Line
            Canvas(modifier = Modifier.fillMaxSize()) {
                val boxSide = minOf(size.width, size.height) * 0.68f
                val left = (size.width - boxSide) / 2f
                val top = (size.height - boxSide) / 2f
                val right = left + boxSide
                val bottom = top + boxSide
                val scrimColor = Color.Black.copy(alpha = 0.56f)

                // 4-region scrim around the clear square scan window
                drawRect(scrimColor, Offset.Zero, Size(size.width, top))
                drawRect(scrimColor, Offset(0f, bottom), Size(size.width, size.height - bottom))
                drawRect(scrimColor, Offset(0f, top), Size(left, boxSide))
                drawRect(scrimColor, Offset(right, top), Size(size.width - right, boxSide))

                // Subtle frame border
                drawRoundRect(
                    color = Color.White.copy(alpha = 0.25f),
                    topLeft = Offset(left, top),
                    size = Size(boxSide, boxSide),
                    cornerRadius = CornerRadius(24f, 24f),
                    style = Stroke(width = 2f),
                )

                // Bold emerald/cyan corner brackets
                val bracketColor = if (scanLocked) Color(0xFF10B981) else Color(0xFF38BDF8)
                val cornerLen = boxSide * 0.14f
                val sw = 8f
                // Top-Left
                drawLine(bracketColor, Offset(left, top + cornerLen), Offset(left, top), strokeWidth = sw, cap = StrokeCap.Round)
                drawLine(bracketColor, Offset(left, top), Offset(left + cornerLen, top), strokeWidth = sw, cap = StrokeCap.Round)
                // Top-Right
                drawLine(bracketColor, Offset(right - cornerLen, top), Offset(right, top), strokeWidth = sw, cap = StrokeCap.Round)
                drawLine(bracketColor, Offset(right, top), Offset(right, top + cornerLen), strokeWidth = sw, cap = StrokeCap.Round)
                // Bottom-Left
                drawLine(bracketColor, Offset(left, bottom - cornerLen), Offset(left, bottom), strokeWidth = sw, cap = StrokeCap.Round)
                drawLine(bracketColor, Offset(left, bottom), Offset(left + cornerLen, bottom), strokeWidth = sw, cap = StrokeCap.Round)
                // Bottom-Right
                drawLine(bracketColor, Offset(right - cornerLen, bottom), Offset(right, bottom), strokeWidth = sw, cap = StrokeCap.Round)
                drawLine(bracketColor, Offset(right, bottom), Offset(right, bottom - cornerLen), strokeWidth = sw, cap = StrokeCap.Round)

                // Smooth animated laser scan line
                if (!scanLocked) {
                    val lineY = top + 16f + (boxSide - 32f) * scanLineProgress
                    drawLine(
                        brush = Brush.horizontalGradient(
                            colors = listOf(Color.Transparent, Color(0xFF38BDF8), Color(0xFF34D399), Color.Transparent),
                            startX = left + 12f,
                            endX = right - 12f,
                        ),
                        start = Offset(left + 12f, lineY),
                        end = Offset(right - 12f, lineY),
                        strokeWidth = 4.5f,
                        cap = StrokeCap.Round,
                    )
                }

                // Tap-to-focus visual ring
                focusTapOffset?.let { pt ->
                    drawCircle(
                        color = Color.White.copy(alpha = 0.85f),
                        radius = 42f,
                        center = pt,
                        style = Stroke(width = 3f),
                    )
                }
            }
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
                if (allowGalleryImport) {
                    OutlinedButton(onClick = {
                        VaultSessionManager.markSystemPickerLaunched()
                        galleryQrPicker.launch("image/*")
                    }) {
                        Icon(Icons.Rounded.PhotoLibrary, contentDescription = null, tint = Color.White)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(trEnNow("Galeriden QR Görseli Seç", "Scan QR from Gallery Image"), color = Color.White)
                    }
                }
            }
        }

        // Top Bar Overlay (Title + Flashlight Toggle + Close — edge-to-edge safe!)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color.Black.copy(alpha = 0.68f))
                .statusBarsPadding()
                .padding(horizontal = 12.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, color = Color.White, fontWeight = FontWeight.Bold)
                val sub = multipartStatus ?: statusSubtitle ?: trEnNow(
                    "QR kodu çerçevenin içine hizalayın · Odaklamak için dokunun",
                    "Align QR code inside frame · Tap anywhere to focus"
                )
                Text(sub, color = Color(0xFF34D399), style = MaterialTheme.typography.bodySmall)
            }
            if (hasFlash && hasCameraPermission) {
                IconButton(onClick = {
                    val next = !torchEnabled
                    torchEnabled = next
                    runBestEffort { cameraRef.get()?.cameraControl?.enableTorch(next) }
                }) {
                    Icon(
                        imageVector = if (torchEnabled) Icons.Rounded.FlashOn else Icons.Rounded.FlashOff,
                        contentDescription = trEnNow("Flaş", "Flashlight"),
                        tint = if (torchEnabled) Color(0xFFFACC15) else Color.White,
                    )
                }
            }
            IconButton(onClick = onDismiss) {
                Icon(Icons.Rounded.Close, contentDescription = trEnNow("Kapat", "Close"), tint = Color.White)
            }
        }

        // Bottom Controls (Feedback Toast + Zoom 1x/2x + Glare EV-1 + Gallery + Paste — edge-to-edge safe!)
        Column(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 16.dp, vertical = 20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            feedbackBanner?.let { msg ->
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = Color(0xFF1E293B).copy(alpha = 0.92f),
                ) {
                    Text(
                        text = msg,
                        color = Color(0xFFFDE047),
                        fontSize = 13.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                    )
                }
            }
            if (hasCameraPermission) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = Color.Black.copy(alpha = 0.65f),
                        onClick = {
                            val nextStep = (zoomStep + 1) % 3
                            zoomStep = nextStep
                            val target = when (nextStep) {
                                1 -> 1.6f
                                2 -> 2.2f
                                else -> 1.0f
                            }
                            runBestEffort {
                                val cam = cameraRef.get() ?: return@runBestEffort
                                val maxZ = cam.cameraInfo.zoomState.value?.maxZoomRatio ?: 2.2f
                                cam.cameraControl.setZoomRatio(minOf(target, maxZ))
                            }
                        },
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Icon(Icons.Rounded.ZoomIn, contentDescription = null, tint = Color.White, modifier = Modifier.size(17.dp))
                            Text(
                                when (zoomStep) {
                                    1 -> "1.6×"
                                    2 -> "2.2×"
                                    else -> "1×"
                                },
                                color = Color.White,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 12.sp,
                            )
                        }
                    }
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = if (screenGlareMode) Color(0xFF0284C7) else Color.Black.copy(alpha = 0.65f),
                        onClick = {
                            val next = !screenGlareMode
                            screenGlareMode = next
                            runBestEffort {
                                val cam = cameraRef.get() ?: return@runBestEffort
                                val range = cam.cameraInfo.exposureState.exposureCompensationRange
                                val targetEv = if (next) (-2).coerceIn(range.lower, range.upper) else 0
                                cam.cameraControl.setExposureCompensationIndex(targetEv)
                            }
                        },
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Icon(Icons.Rounded.BrightnessMedium, contentDescription = null, tint = Color.White, modifier = Modifier.size(17.dp))
                            Text(trEnNow("Ekran", "Screen"), color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                        }
                    }
                    if (allowGalleryImport) {
                        Surface(
                            shape = RoundedCornerShape(24.dp),
                            color = Color.Black.copy(alpha = 0.65f),
                            onClick = {
                                VaultSessionManager.markSystemPickerLaunched()
                                galleryQrPicker.launch("image/*")
                            },
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Icon(Icons.Rounded.PhotoLibrary, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
                                Text(trEnNow("Galeri", "Gallery"), color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                            }
                        }
                    }
                    if (onPasteLinkManually != null) {
                        Surface(
                            shape = RoundedCornerShape(24.dp),
                            color = Color.Black.copy(alpha = 0.65f),
                            onClick = onPasteLinkManually,
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
                                Text(trEnNow("Bağlantı", "Paste Link"), color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                            }
                        }
                    }
                }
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
        VaultSessionManager.markSystemPickerFinished()
        hasCameraPermission = it
    }
    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            VaultSessionManager.markSystemPickerLaunched()
            permLauncher.launch(Manifest.permission.CAMERA)
        }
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
            runBestEffort { cameraProviderRef.get()?.unbindAll() }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            disposed.set(true)
            runBestEffort { cameraProviderRef.getAndSet(null)?.unbindAll() }
            captureExecutor.shutdown()
            val old = capturedBitmap
            capturedBitmap = null
            if (old != null) {
                runBestEffort { if (!old.isRecycled) old.recycle() }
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
                            runBestEffort {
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
                                                        runBestEffort { if (!finalBmp.isRecycled) finalBmp.recycle() }
                                                    } else {
                                                        capturedBitmap = finalBmp
                                                    }
                                                }
                                            }
                                        }
                                    } finally {
                                        image.close()
                                    }
                                }

                                override fun onError(exception: ImageCaptureException) {
                                    ContextCompat.getMainExecutor(context).execute {
                                        android.widget.Toast.makeText(
                                            context,
                                            trEnNow("Fotoğraf çekilemedi: ${exception.message ?: "Kamera hatası"}", "Capture failed: ${exception.message ?: "Camera error"}"),
                                            android.widget.Toast.LENGTH_SHORT,
                                        ).show()
                                    }
                                }
                            }
                        )
                    },
                    shape = CircleShape,
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .navigationBarsPadding()
                        .padding(bottom = 36.dp)
                        .size(72.dp),
                ) {
                    Icon(Icons.Rounded.CameraAlt, contentDescription = trEnNow("Çek", "Capture"), modifier = Modifier.size(32.dp))
                }
            } else {
                Column(
                    modifier = Modifier
                        .align(Alignment.Center)
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(trEnNow("Kamera izni gerekli", "Camera permission required"), color = Color.White, fontWeight = FontWeight.Bold)
                    Button(onClick = {
                        VaultSessionManager.markSystemPickerLaunched()
                        permLauncher.launch(Manifest.permission.CAMERA)
                    }) {
                        Text(trEnNow("Kamera İzni Ver", "Grant Camera Permission"))
                    }
                }
            }
        } else {
            // Interactive Redaction Brush Canvas over RAM Bitmap (aspect-ratio preserving!)
            val imgAspect = (bmp.width.toFloat() / bmp.height.coerceAtLeast(1).toFloat()).coerceIn(0.35f, 3.0f)
            androidx.compose.foundation.layout.BoxWithConstraints(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
                    .navigationBarsPadding()
                    .padding(top = 64.dp, bottom = 96.dp),
                contentAlignment = Alignment.Center,
            ) {
                val maxW = maxWidth
                val maxH = maxHeight
                val boxW = if (maxW / maxH > imgAspect) maxH * imgAspect else maxW
                val boxH = boxW / imgAspect
                Box(
                    modifier = Modifier
                        .size(width = boxW, height = boxH)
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
                        contentScale = ContentScale.Fit,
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
            }

            // Bottom Redaction Controls
            Surface(
                color = Color.Black.copy(alpha = 0.78f),
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .navigationBarsPadding(),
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
                        capturedBitmap = null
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
                                // FAIL-CLOSED ISOLATED CDR: NEVER fall back to raw unsanitized PNG!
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
                .background(Color.Black.copy(alpha = 0.68f))
                .statusBarsPadding()
                .padding(horizontal = 12.dp, vertical = 12.dp),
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
