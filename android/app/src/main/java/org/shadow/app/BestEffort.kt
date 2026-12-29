package org.shadow.app

import kotlinx.coroutines.CancellationException
import org.shadow.app.security.ShadowDebugTrace

/**
 * Executes an optional platform / hardware cleanup or defensive side-effect whose failure is
 * non-fatal (for example, releasing an audio focus lock or clearing an already-deleted file).
 *
 * Structured concurrency cancellation (`CancellationException`) is always rethrown untouched.
 * In Debug builds, any caught exception is surfaced to `PiristuTrace` so multi-VM full check-ups
 * NEVER miss silently swallowed platform errors; in Release builds R8 removes the debug branch.
 */
internal inline fun runBestEffort(site: String = "best_effort", block: () -> Unit) {
    try {
        block()
    } catch (ce: CancellationException) {
        throw ce
    } catch (t: Throwable) {
        ShadowDebugTrace.bestEffortCatch(site, t)
    }
}
