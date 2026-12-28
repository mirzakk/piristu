package org.shadow.app

import kotlin.coroutines.cancellation.CancellationException

/**
 * Executes a best-effort side effect (hardware/resource cleanup, optional Android API call, or UI
 * teardown) without allocating an unused [Result] and without swallowing coroutine
 * [CancellationException].
 */
internal inline fun runBestEffort(block: () -> Unit) {
    try {
        block()
    } catch (ce: CancellationException) {
        throw ce
    } catch (_: Throwable) {
        // Intentionally ignored for best-effort cleanup and platform-guarded side effects.
    }
}
