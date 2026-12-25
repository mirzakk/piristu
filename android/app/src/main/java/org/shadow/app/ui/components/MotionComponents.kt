package org.shadow.app.ui.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Tactile spring press scale animation (`scale 0.94f` on touch down with soft bounce back).
 * Attach to buttons, chips, cards, and interactive rows so clicks never feel rigid or lifeless.
 */
fun Modifier.springPressScale(
    interactionSource: MutableInteractionSource,
    pressedScale: Float = 0.94f,
): Modifier = composed {
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) pressedScale else 1f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMedium,
        ),
        label = "springPressScale",
    )
    graphicsLayer {
        scaleX = scale
        scaleY = scale
    }
}

/**
 * Smooth directional screen transition (`slide + fade`) for hierarchical navigation.
 */
fun <S> slideScreenTransform(forward: Boolean = true): AnimatedContentTransitionScope<S>.() -> ContentTransform = {
    if (forward) {
        (slideInHorizontally(
            initialOffsetX = { fullWidth -> (fullWidth * 0.22f).toInt() },
            animationSpec = tween(260, easing = FastOutSlowInEasing),
        ) + fadeIn(tween(220))) togetherWith (slideOutHorizontally(
            targetOffsetX = { fullWidth -> -(fullWidth * 0.12f).toInt() },
            animationSpec = tween(220, easing = FastOutSlowInEasing),
        ) + fadeOut(tween(180)))
    } else {
        (slideInHorizontally(
            initialOffsetX = { fullWidth -> -(fullWidth * 0.18f).toInt() },
            animationSpec = tween(240, easing = FastOutSlowInEasing),
        ) + fadeIn(tween(200))) togetherWith (slideOutHorizontally(
            targetOffsetX = { fullWidth -> (fullWidth * 0.22f).toInt() },
            animationSpec = tween(220, easing = FastOutSlowInEasing),
        ) + fadeOut(tween(180)))
    }
}

/**
 * Crisp Material 3 fade-through transition for switching between the 5 bottom navigation tabs.
 */
@Composable
fun <T> SmoothTabTransition(
    targetState: T,
    modifier: Modifier = Modifier,
    content: @Composable (T) -> Unit,
) {
    AnimatedContent(
        targetState = targetState,
        modifier = modifier,
        transitionSpec = {
            (fadeIn(tween(200, easing = FastOutSlowInEasing)) +
                scaleIn(initialScale = 0.985f, animationSpec = tween(220, easing = FastOutSlowInEasing)))
                .togetherWith(
                    fadeOut(tween(140)) + scaleOut(targetScale = 0.985f, animationSpec = tween(140))
                )
        },
        label = "SmoothTabTransition",
        content = { state -> content(state) },
    )
}

/**
 * Smoothly animated progress bar (used in live Polls, Voice Note playback, and Onboarding steps).
 */
@Composable
fun AnimatedSmoothBar(
    targetProgress: Float,
    color: Color,
    trackColor: Color,
    height: Dp = 5.dp,
    modifier: Modifier = Modifier,
) {
    val animated by animateFloatAsState(
        targetValue = targetProgress.coerceIn(0f, 1f),
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioNoBouncy,
            stiffness = Spring.StiffnessMediumLow,
        ),
        label = "AnimatedSmoothBar",
    )
    LinearProgressIndicator(
        progress = { animated },
        color = color,
        trackColor = trackColor,
        modifier = modifier
            .fillMaxWidth()
            .height(height)
            .clip(RoundedCornerShape(height / 2)),
    )
}

/**
 * Spring-popping animated PIN indicator dot.
 */
@Composable
fun AnimatedPinDot(filled: Boolean) {
    val scale by animateFloatAsState(
        targetValue = if (filled) 1.22f else 1.0f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessMedium,
        ),
        label = "PinDotScale",
    )
    val color by animateColorAsState(
        targetValue = if (filled) MaterialTheme.colorScheme.primary
        else MaterialTheme.colorScheme.outline.copy(alpha = 0.45f),
        animationSpec = tween(180),
        label = "PinDotColor",
    )
    Box(
        modifier = Modifier
            .padding(horizontal = 6.dp)
            .size(13.dp)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(CircleShape)
            .background(color)
    )
}
