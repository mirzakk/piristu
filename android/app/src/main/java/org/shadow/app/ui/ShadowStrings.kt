package org.shadow.app.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf

/**
 * Runtime bilingual TR / EN string provider (`PRT-11` FIXED!).
 * Switchable instantaneously in Profile -> Appearance/Language without restarting the Activity!
 */
val LocalShadowLang = staticCompositionLocalOf { "tr" }

fun trEnLang(lang: String, tr: String, en: String): String =
    if (lang.equals("en", ignoreCase = true)) en else tr

@Composable
fun trEn(tr: String, en: String): String = trEnLang(LocalShadowLang.current, tr, en)
