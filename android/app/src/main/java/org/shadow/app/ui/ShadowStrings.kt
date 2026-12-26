package org.shadow.app.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf

fun defaultDeviceLang(): String =
    if (java.util.Locale.getDefault().language.equals("tr", ignoreCase = true)) "tr" else "en"

/**
 * Runtime bilingual TR / EN string provider.
 * Defaults to the device locale (`tr` on Turkish devices, `en` otherwise) and switches
 * instantaneously in Profile -> Appearance & Chats without restarting the Activity.
 */
val LocalShadowLang = staticCompositionLocalOf { defaultDeviceLang() }

/**
 * Snapshot-backed global language state so BOTH `@Composable` scopes (reactive recomposition)
 * and non-composable callbacks/bridge helpers (`onClick`, `Toast`, `formatTimeLabel`) reflect
 * the user's selected language immediately.
 */
var CurrentShadowLang: String by mutableStateOf(defaultDeviceLang())

fun trEnLang(lang: String, tr: String, en: String): String =
    if (lang.equals("en", ignoreCase = true)) en else tr

fun trEnNow(tr: String, en: String): String = trEnLang(CurrentShadowLang, tr, en)

@Composable
fun trEn(tr: String, en: String): String = trEnLang(LocalShadowLang.current, tr, en)
