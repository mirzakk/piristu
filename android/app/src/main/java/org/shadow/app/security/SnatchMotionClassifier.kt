package org.shadow.app.security

import kotlin.math.sqrt

enum class SnatchSensitivity(val code: String) {
    OFF("off"),
    SMART_SNATCH("smart"),
    HIGH_SENSITIVITY("high");

    companion object {
        fun fromCode(code: String?): SnatchSensitivity =
            entries.firstOrNull { it.code.equals(code, ignoreCase = true) } ?: SMART_SNATCH
    }
}

enum class SnatchDecision {
    NONE,
    REJECT_DROP,
    REJECT_SHAKE_OR_PUTDOWN,
    REJECT_NORMAL_MOTION,
    LOCK_SNATCH_AND_RUN,
    LOCK_VIOLENT_WRENCH,
}

data class SnatchLiveTelemetry(
    val linearMag: Float = 0f,
    val accelTotalMag: Float = 9.81f,
    val gyroMag: Float = 0f,
    val freeFallActive: Boolean = false,
    val hasGyroscope: Boolean = true,
    val stateName: String = "IDLE",
    val lastDecision: SnatchDecision = SnatchDecision.NONE,
    val lastPeakLinear: Float = 0f,
    val lastPeakGyro: Float = 0f,
    val lastPostRms: Float = 0f,
    val lastStillRatio: Float = 0f,
)

/**
 * Anti-Snatch v2 — 3-Stage Biomechanical Motion Classifier (Pure Kotlin, Deterministic & Unit-Testable).
 *
 * Distinguishes real physical phone snatching from everyday user motions:
 * - **Drop onto floor/bed (30 cm – 1.5 m):** Free-fall (`|a_total| < 2.8 m/s²` for `>= 80 ms`)
 *   followed by impact and post-impact stillness (`stillRatio >= 0.65`) → **REJECT_DROP (NO lock)**.
 * - **Hand shake / table put-down / bus bump:** No free-fall, impact followed by stillness
 *   (`stillRatio >= 0.70`) or low post-impact running energy → **REJECT_SHAKE_OR_PUTDOWN / REJECT_NORMAL_MOTION**.
 * - **Real snatch-and-run:** Multi-sample impulse (`>= 2` samples in `80 ms`), wrist-twist angular
 *   velocity (`gyro >= 5.5 rad/s`, or linear-only fallback on budget phones without gyro), followed
 *   by sustained running/fleeing RMS (`>= 4.2 m/s²`, `stillRatio < 0.45`) → **LOCK_SNATCH_AND_RUN**.
 * - **Violent wrench from hand:** Extreme spike (`>= 55 m/s²`) + violent twist (`>= 9.0 rad/s`),
 *   no free-fall, sustained post-impact movement (`postRms >= 3.0`) → **LOCK_VIOLENT_WRENCH**.
 */
class SnatchMotionClassifier(
    var sensitivity: SnatchSensitivity = SnatchSensitivity.SMART_SNATCH,
    val hasGyroscope: Boolean = true,
) {
    private enum class State { IDLE, POST_IMPACT }

    private data class TimedScalar(val tsMs: Long, val value: Float)

    private var state: State = State.IDLE

    // Low-pass gravity filter for budget phones lacking hardware TYPE_LINEAR_ACCELERATION
    private var gravityInitialized = false
    private var gx = 0f
    private var gy = 0f
    private var gz = 9.81f

    // 600 ms rolling raw accelerometer & 350 ms gyroscope ring buffers
    private val accelRing = ArrayDeque<TimedScalar>(64)
    private val gyroRing = ArrayDeque<TimedScalar>(64)
    private val recentImpulses = ArrayDeque<TimedScalar>(16)

    // Post-impact analysis window (700 ms)
    private var impactStartMs: Long = 0L
    private var impactFreeFallDetected: Boolean = false
    private var impactPeakLinear: Float = 0f
    private var impactPeakGyro: Float = 0f
    private var postImpactSumSq: Double = 0.0
    private var postImpactSamples: Int = 0
    private var postImpactStillSamples: Int = 0

    // Latest live telemetry snapshot (used by Settings Calibration / Sensor Test card)
    private var lastLinearMag: Float = 0f
    private var lastAccelMag: Float = 9.81f
    private var lastGyroMag: Float = 0f
    private var lastDecision: SnatchDecision = SnatchDecision.NONE
    private var lastPeakLinear: Float = 0f
    private var lastPeakGyro: Float = 0f
    private var lastPostRms: Float = 0f
    private var lastStillRatio: Float = 0f

    fun reset() {
        state = State.IDLE
        accelRing.clear()
        gyroRing.clear()
        recentImpulses.clear()
        impactStartMs = 0L
        impactFreeFallDetected = false
        impactPeakLinear = 0f
        impactPeakGyro = 0f
        postImpactSumSq = 0.0
        postImpactSamples = 0
        postImpactStillSamples = 0
    }

    fun snapshotTelemetry(): SnatchLiveTelemetry = SnatchLiveTelemetry(
        linearMag = lastLinearMag,
        accelTotalMag = lastAccelMag,
        gyroMag = lastGyroMag,
        freeFallActive = isFreeFallInRecentWindow(accelRing.lastOrNull()?.tsMs ?: 0L),
        hasGyroscope = hasGyroscope,
        stateName = state.name,
        lastDecision = lastDecision,
        lastPeakLinear = lastPeakLinear,
        lastPeakGyro = lastPeakGyro,
        lastPostRms = lastPostRms,
        lastStillRatio = lastStillRatio,
    )

    /**
     * Feed raw `TYPE_ACCELEROMETER` (`x, y, z` including gravity) for free-fall detection.
     * When `deriveLinearFallback == true` (budget phones without `TYPE_LINEAR_ACCELERATION`),
     * applies an alpha=0.80 gravity low-pass filter and feeds the linear pipeline automatically!
     */
    fun onAccelerometer(
        x: Float,
        y: Float,
        z: Float,
        nowMs: Long,
        deriveLinearFallback: Boolean = false,
    ): SnatchDecision {
        val totalMag = sqrt(x * x + y * y + z * z)
        lastAccelMag = totalMag
        accelRing.addLast(TimedScalar(nowMs, totalMag))
        while (accelRing.isNotEmpty() && nowMs - accelRing.first().tsMs > FREE_FALL_WINDOW_MS) {
            accelRing.removeFirst()
        }
        if (!deriveLinearFallback) {
            return SnatchDecision.NONE
        }
        if (!gravityInitialized) {
            gx = x; gy = y; gz = z
            gravityInitialized = true
            return SnatchDecision.NONE
        }
        val alpha = 0.80f
        gx = alpha * gx + (1f - alpha) * x
        gy = alpha * gy + (1f - alpha) * y
        gz = alpha * gz + (1f - alpha) * z
        return onLinearAcceleration(x - gx, y - gy, z - gz, nowMs)
    }

    /** Feed hardware `TYPE_GYROSCOPE` (`wx, wy, wz` in rad/s). */
    fun onGyroscope(wx: Float, wy: Float, wz: Float, nowMs: Long) {
        val mag = sqrt(wx * wx + wy * wy + wz * wz)
        lastGyroMag = mag
        gyroRing.addLast(TimedScalar(nowMs, mag))
        while (gyroRing.isNotEmpty() && nowMs - gyroRing.first().tsMs > GYRO_RING_WINDOW_MS) {
            gyroRing.removeFirst()
        }
        if (state == State.POST_IMPACT && nowMs - impactStartMs <= GYRO_IMPACT_HALF_WINDOW_MS) {
            if (mag > impactPeakGyro) impactPeakGyro = mag
        }
    }

    /** Feed `TYPE_LINEAR_ACCELERATION` (gravity-removed `x, y, z` in m/s²). */
    fun onLinearAcceleration(lx: Float, ly: Float, lz: Float, nowMs: Long): SnatchDecision {
        if (sensitivity == SnatchSensitivity.OFF) return SnatchDecision.NONE

        val linMag = sqrt(lx * lx + ly * ly + lz * lz)
        lastLinearMag = linMag

        val impulseThresh = when (sensitivity) {
            SnatchSensitivity.HIGH_SENSITIVITY -> 20.0f
            SnatchSensitivity.SMART_SNATCH -> 26.0f
            SnatchSensitivity.OFF -> return SnatchDecision.NONE
        }

        if (state == State.IDLE) {
            if (linMag >= impulseThresh) {
                recentImpulses.addLast(TimedScalar(nowMs, linMag))
            }
            while (recentImpulses.isNotEmpty() && nowMs - recentImpulses.first().tsMs > MULTI_SAMPLE_WINDOW_MS) {
                recentImpulses.removeFirst()
            }
            // Require >= 2 sustained impulse samples inside 80 ms to reject single-frame sensor spikes / taps!
            if (recentImpulses.size >= 2) {
                state = State.POST_IMPACT
                impactStartMs = nowMs
                impactPeakLinear = recentImpulses.maxOf { it.value }
                impactFreeFallDetected = isFreeFallInRecentWindow(nowMs)
                impactPeakGyro = peakGyroNear(nowMs)
                postImpactSumSq = 0.0
                postImpactSamples = 0
                postImpactStillSamples = 0
                recentImpulses.clear()
            }
            return SnatchDecision.NONE
        }

        // POST_IMPACT window: ignore initial 120 ms bounce ringing, then measure 580 ms post-impact motion!
        val elapsed = nowMs - impactStartMs
        if (elapsed <= GYRO_IMPACT_HALF_WINDOW_MS && linMag > impactPeakLinear) {
            impactPeakLinear = linMag
        }
        if (elapsed >= POST_IMPACT_SETTLE_MS) {
            postImpactSumSq += (linMag * linMag).toDouble()
            postImpactSamples++
            if (linMag < STILL_THRESHOLD_MS2) {
                postImpactStillSamples++
            }
        }

        if (elapsed < POST_IMPACT_TOTAL_MS) {
            return SnatchDecision.NONE
        }

        // Classify the 700 ms post-impact window!
        val postRms = if (postImpactSamples > 0) {
            sqrt(postImpactSumSq / postImpactSamples.toDouble()).toFloat()
        } else {
            0f
        }
        val stillRatio = if (postImpactSamples > 0) {
            postImpactStillSamples.toFloat() / postImpactSamples.toFloat()
        } else {
            1f
        }

        val decision = classifyWindow(
            peakLin = impactPeakLinear,
            peakGyro = impactPeakGyro,
            freeFall = impactFreeFallDetected,
            postRms = postRms,
            stillRatio = stillRatio,
        )

        lastDecision = decision
        lastPeakLinear = impactPeakLinear
        lastPeakGyro = impactPeakGyro
        lastPostRms = postRms
        lastStillRatio = stillRatio
        state = State.IDLE
        return decision
    }

    private fun classifyWindow(
        peakLin: Float,
        peakGyro: Float,
        freeFall: Boolean,
        postRms: Float,
        stillRatio: Float,
    ): SnatchDecision {
        // 1. Classic phone drop onto floor/bed: free-fall precedes impact, phone comes to rest after bounce!
        if (freeFall && stillRatio >= 0.65f) {
            return SnatchDecision.REJECT_DROP
        }
        // 2. Hand shake / firm table put-down / single bus jolt: phone settles back to steady reading posture!
        if (!freeFall && stillRatio >= 0.70f) {
            return SnatchDecision.REJECT_SHAKE_OR_PUTDOWN
        }

        val (minGyro, minRunRms, maxStill, wrenchLin, wrenchGyro, wrenchRms) = when (sensitivity) {
            SnatchSensitivity.HIGH_SENSITIVITY -> Thresholds(4.2f, 3.4f, 0.50f, 45.0f, 7.5f, 2.5f)
            SnatchSensitivity.SMART_SNATCH -> Thresholds(5.5f, 4.2f, 0.45f, 55.0f, 9.0f, 3.0f)
            SnatchSensitivity.OFF -> return SnatchDecision.NONE
        }

        // 3. Violent wrench straight from user's hand (no free-fall, massive peak + twist + ongoing motion)
        val gyroWrenchOk = !hasGyroscope || peakGyro >= wrenchGyro
        if (!freeFall && peakLin >= wrenchLin && gyroWrenchOk && postRms >= wrenchRms && stillRatio < 0.55f) {
            return SnatchDecision.LOCK_VIOLENT_WRENCH
        }

        // 4. Snatch-and-run: wrist twist + sustained fleeing acceleration after impact (not a stationary drop)
        val gyroSnatchOk = !hasGyroscope || peakGyro >= minGyro
        // On gyroless budget phones, demand slightly higher impulse & sustained motion to avoid false positives!
        val gyrolessLinOk = hasGyroscope || peakLin >= (if (sensitivity == SnatchSensitivity.HIGH_SENSITIVITY) 26.0f else 32.0f)
        if (!freeFall && gyroSnatchOk && gyrolessLinOk && postRms >= minRunRms && stillRatio < maxStill) {
            return SnatchDecision.LOCK_SNATCH_AND_RUN
        }

        return SnatchDecision.REJECT_NORMAL_MOTION
    }

    private fun isFreeFallInRecentWindow(nowMs: Long): Boolean {
        var lowRunStart: Long? = null
        var maxLowDuration = 0L
        for (s in accelRing) {
            if (nowMs - s.tsMs > FREE_FALL_WINDOW_MS) continue
            if (s.value < FREE_FALL_THRESHOLD_MS2) {
                if (lowRunStart == null) lowRunStart = s.tsMs
                val dur = s.tsMs - lowRunStart
                if (dur > maxLowDuration) maxLowDuration = dur
            } else {
                lowRunStart = null
            }
        }
        return maxLowDuration >= FREE_FALL_MIN_DURATION_MS
    }

    private fun peakGyroNear(impactMs: Long): Float {
        var best = 0f
        for (g in gyroRing) {
            if (kotlin.math.abs(impactMs - g.tsMs) <= GYRO_IMPACT_HALF_WINDOW_MS && g.value > best) {
                best = g.value
            }
        }
        return best
    }

    private data class Thresholds(
        val minGyro: Float,
        val minRunRms: Float,
        val maxStill: Float,
        val wrenchLin: Float,
        val wrenchGyro: Float,
        val wrenchRms: Float,
    )

    companion object {
        const val FREE_FALL_WINDOW_MS = 600L
        const val FREE_FALL_THRESHOLD_MS2 = 2.8f
        const val FREE_FALL_MIN_DURATION_MS = 80L
        const val MULTI_SAMPLE_WINDOW_MS = 80L
        const val GYRO_RING_WINDOW_MS = 350L
        const val GYRO_IMPACT_HALF_WINDOW_MS = 150L
        const val POST_IMPACT_SETTLE_MS = 120L
        const val POST_IMPACT_TOTAL_MS = 700L
        const val STILL_THRESHOLD_MS2 = 2.2f

        fun isLockDecision(d: SnatchDecision): Boolean =
            d == SnatchDecision.LOCK_SNATCH_AND_RUN || d == SnatchDecision.LOCK_VIOLENT_WRENCH
    }
}
