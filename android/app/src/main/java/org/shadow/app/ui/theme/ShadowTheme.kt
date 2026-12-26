package org.shadow.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.sp
import org.shadow.app.ui.trEnNow

/**
 * Legacy palette preserved for optional Expert Security & Decoy Camouflage screens.
 */
object ShadowColors {
    val OledBlack = Color(0xFF05070B)
    val SurfaceDark = Color(0xFF0E131C)
    val SurfaceCard = Color(0xFF151C28)
    val BorderSubtle = Color(0xFF232D3F)
    val VerifiedEmerald = Color(0xFF10B981)
    val QuantumCyan = Color(0xFF38BDF8)
    val WarningAmber = Color(0xFFF59E0B)
    val PanicCrimson = Color(0xFFEF4444)
    val TextPrimary = Color(0xFFF1F5F9)
    val TextMuted = Color(0xFF94A3B8)
}

enum class ShadowThemeMode(val wireKey: String, private val trLabel: String, private val enLabel: String) {
    Light("light", "Aydınlık", "Light"),
    Dark("dark", "Modern Koyu", "Modern Dark"),
    Oled("oled", "Tam Siyah (OLED)", "Pure Black (OLED)");

    val displayLabel: String
        get() = trEnNow(trLabel, enLabel)

    companion object {
        fun fromWire(value: String?): ShadowThemeMode =
            entries.firstOrNull { it.wireKey.equals(value, ignoreCase = true) } ?: Dark
    }
}

enum class ShadowAccentPalette(
    val wireKey: String,
    private val trLabel: String,
    private val enLabel: String,
    val primaryLight: Color,
    val primaryDark: Color,
    val bubbleOutgoingLight: Color,
    val bubbleOutgoingDark: Color,
    val bubbleOutgoingTextLight: Color,
    val bubbleOutgoingTextDark: Color,
) {
    Ocean(
        wireKey = "ocean",
        trLabel = "Okyanus Mavisi",
        enLabel = "Ocean Blue",
        primaryLight = Color(0xFF0284C7),
        primaryDark = Color(0xFF38BDF8),
        bubbleOutgoingLight = Color(0xFF0284C7),
        bubbleOutgoingDark = Color(0xFF0369A1),
        bubbleOutgoingTextLight = Color(0xFFFFFFFF),
        bubbleOutgoingTextDark = Color(0xFFF8FAFC),
    ),
    Emerald(
        wireKey = "emerald",
        trLabel = "Zümrüt Yeşili",
        enLabel = "Emerald Green",
        primaryLight = Color(0xFF059669),
        primaryDark = Color(0xFF10B981),
        bubbleOutgoingLight = Color(0xFF059669),
        bubbleOutgoingDark = Color(0xFF047857),
        bubbleOutgoingTextLight = Color(0xFFFFFFFF),
        bubbleOutgoingTextDark = Color(0xFFECFDF5),
    ),
    Royal(
        wireKey = "royal",
        trLabel = "Kraliyet Moru",
        enLabel = "Royal Purple",
        primaryLight = Color(0xFF7C3AED),
        primaryDark = Color(0xFFA78BFA),
        bubbleOutgoingLight = Color(0xFF7C3AED),
        bubbleOutgoingDark = Color(0xFF5B21B6),
        bubbleOutgoingTextLight = Color(0xFFFFFFFF),
        bubbleOutgoingTextDark = Color(0xFFF5F3FF),
    ),
    Amber(
        wireKey = "amber",
        trLabel = "Kehribar",
        enLabel = "Amber Gold",
        primaryLight = Color(0xFFD97706),
        primaryDark = Color(0xFFF59E0B),
        bubbleOutgoingLight = Color(0xFFD97706),
        bubbleOutgoingDark = Color(0xFFB45309),
        bubbleOutgoingTextLight = Color(0xFFFFFFFF),
        bubbleOutgoingTextDark = Color(0xFFFFFBEB),
    ),
    Slate(
        wireKey = "slate",
        trLabel = "Klasik Arduvaz",
        enLabel = "Classic Slate",
        primaryLight = Color(0xFF334155),
        primaryDark = Color(0xFF94A3B8),
        bubbleOutgoingLight = Color(0xFF334155),
        bubbleOutgoingDark = Color(0xFF334155),
        bubbleOutgoingTextLight = Color(0xFFFFFFFF),
        bubbleOutgoingTextDark = Color(0xFFF8FAFC),
    );

    val displayLabel: String
        get() = trEnNow(trLabel, enLabel)

    companion object {
        fun fromWire(value: String?): ShadowAccentPalette =
            entries.firstOrNull { it.wireKey.equals(value, ignoreCase = true) } ?: Ocean
    }
}

data class ShadowExtendedColors(
    val mode: ShadowThemeMode,
    val accent: ShadowAccentPalette,
    val chatCanvas: Color,
    val outgoingBubble: Color,
    val outgoingBubbleText: Color,
    val incomingBubble: Color,
    val incomingBubbleText: Color,
    val cardSurface: Color,
    val subtleDivider: Color,
    val mutedText: Color,
    val verifiedGreen: Color,
    val unreadBadge: Color,
    val dangerRed: Color,
    val storyRingStart: Color,
    val storyRingEnd: Color,
)

val LocalShadowColors = staticCompositionLocalOf {
    buildExtendedColors(ShadowThemeMode.Dark, ShadowAccentPalette.Ocean)
}

fun buildExtendedColors(
    mode: ShadowThemeMode,
    accent: ShadowAccentPalette,
): ShadowExtendedColors = when (mode) {
    ShadowThemeMode.Light -> ShadowExtendedColors(
        mode = mode,
        accent = accent,
        chatCanvas = Color(0xFFF1F5F9),
        outgoingBubble = accent.bubbleOutgoingLight,
        outgoingBubbleText = accent.bubbleOutgoingTextLight,
        incomingBubble = Color(0xFFFFFFFF),
        incomingBubbleText = Color(0xFF0F172A),
        cardSurface = Color(0xFFFFFFFF),
        subtleDivider = Color(0xFFE2E8F0),
        mutedText = Color(0xFF64748B),
        verifiedGreen = Color(0xFF10B981),
        unreadBadge = accent.primaryLight,
        dangerRed = Color(0xFFDC2626),
        storyRingStart = accent.primaryLight,
        storyRingEnd = Color(0xFF10B981),
    )
    ShadowThemeMode.Dark -> ShadowExtendedColors(
        mode = mode,
        accent = accent,
        chatCanvas = Color(0xFF0B1120),
        outgoingBubble = accent.bubbleOutgoingDark,
        outgoingBubbleText = accent.bubbleOutgoingTextDark,
        incomingBubble = Color(0xFF1E293B),
        incomingBubbleText = Color(0xFFF1F5F9),
        cardSurface = Color(0xFF1E293B),
        subtleDivider = Color(0xFF334155),
        mutedText = Color(0xFF94A3B8),
        verifiedGreen = Color(0xFF10B981),
        unreadBadge = accent.primaryDark,
        dangerRed = Color(0xFFEF4444),
        storyRingStart = accent.primaryDark,
        storyRingEnd = Color(0xFF34D399),
    )
    ShadowThemeMode.Oled -> ShadowExtendedColors(
        mode = mode,
        accent = accent,
        chatCanvas = Color(0xFF000000),
        outgoingBubble = accent.bubbleOutgoingDark,
        outgoingBubbleText = accent.bubbleOutgoingTextDark,
        incomingBubble = Color(0xFF111622),
        incomingBubbleText = Color(0xFFF8FAFC),
        cardSurface = Color(0xFF0E131C),
        subtleDivider = Color(0xFF1E293B),
        mutedText = Color(0xFF94A3B8),
        verifiedGreen = Color(0xFF10B981),
        unreadBadge = accent.primaryDark,
        dangerRed = Color(0xFFEF4444),
        storyRingStart = accent.primaryDark,
        storyRingEnd = Color(0xFF10B981),
    )
}

@Composable
fun ShadowAppTheme(
    mode: ShadowThemeMode = ShadowThemeMode.Dark,
    accent: ShadowAccentPalette = ShadowAccentPalette.Ocean,
    fontScale: Float = 1.0f,
    content: @Composable () -> Unit,
) {
    val ext = buildExtendedColors(mode, accent)
    val colorScheme = when (mode) {
        ShadowThemeMode.Light -> lightColorScheme(
            primary = accent.primaryLight,
            onPrimary = Color.White,
            secondary = Color(0xFF10B981),
            onSecondary = Color.White,
            background = Color(0xFFF8FAFC),
            onBackground = Color(0xFF0F172A),
            surface = Color(0xFFFFFFFF),
            onSurface = Color(0xFF0F172A),
            surfaceVariant = Color(0xFFF1F5F9),
            onSurfaceVariant = Color(0xFF475569),
            outline = Color(0xFFCBD5E1),
            error = Color(0xFFDC2626),
        )
        ShadowThemeMode.Dark -> darkColorScheme(
            primary = accent.primaryDark,
            onPrimary = Color(0xFF0B1120),
            secondary = Color(0xFF10B981),
            onSecondary = Color(0xFF06281E),
            background = Color(0xFF0F172A),
            onBackground = Color(0xFFF1F5F9),
            surface = Color(0xFF1E293B),
            onSurface = Color(0xFFF1F5F9),
            surfaceVariant = Color(0xFF162032),
            onSurfaceVariant = Color(0xFF94A3B8),
            outline = Color(0xFF334155),
            error = Color(0xFFEF4444),
        )
        ShadowThemeMode.Oled -> darkColorScheme(
            primary = accent.primaryDark,
            onPrimary = Color(0xFF000000),
            secondary = Color(0xFF10B981),
            onSecondary = Color(0xFF000000),
            background = Color(0xFF000000),
            onBackground = Color(0xFFF8FAFC),
            surface = Color(0xFF0B0F17),
            onSurface = Color(0xFFF8FAFC),
            surfaceVariant = Color(0xFF121824),
            onSurfaceVariant = Color(0xFF94A3B8),
            outline = Color(0xFF1E293B),
            error = Color(0xFFEF4444),
        )
    }

    val scale = fontScale.coerceIn(0.85f, 1.35f)
    val scaledTypography = Typography(
        bodyLarge = TextStyle(fontSize = (16f * scale).sp, lineHeight = (22f * scale).sp),
        bodyMedium = TextStyle(fontSize = (14f * scale).sp, lineHeight = (20f * scale).sp),
        bodySmall = TextStyle(fontSize = (12f * scale).sp, lineHeight = (16f * scale).sp),
    )

    CompositionLocalProvider(LocalShadowColors provides ext) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = scaledTypography,
            content = content,
        )
    }
}

@Composable
fun ShadowStealthTheme(content: @Composable () -> Unit) {
    ShadowAppTheme(
        mode = ShadowThemeMode.Dark,
        accent = ShadowAccentPalette.Ocean,
        fontScale = 1.0f,
        content = content,
    )
}
