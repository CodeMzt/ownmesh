// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val LocalOwnMeshColors = staticCompositionLocalOf { OwnMeshTokens.Light }

@Immutable
data class OwnMeshMaterialTheme(
    val colors: OwnMeshColors,
    val reducedTransparency: Boolean,
)

/** Access the current OwnMesh token set: `OwnMeshTheme.colors`. */
object OwnMeshTheme {
    val colors: OwnMeshColors
        @Composable get() = LocalOwnMeshColors.current
    val reducedTransparency: Boolean
        @Composable get() = LocalOwnMeshReducedTransparency.current
}

val LocalOwnMeshReducedTransparency = staticCompositionLocalOf { false }

/** Typography from tokens.json typography.styles; system fonts only, tabular numerals on data. */
object OwnMeshType {
    private val displaySans = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Bold, fontSize = 32.sp, lineHeight = 36.sp, letterSpacing = (-0.6).sp)
    private val displaySerif = displaySans.copy(fontFamily = FontFamily.Serif)
    val display: TextStyle @Composable get() = if (OwnMeshTheme.colors.isDark) displaySans else displaySerif
    private val title1Sans = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Bold, fontSize = 26.sp, lineHeight = 31.sp, letterSpacing = (-0.5).sp)
    private val title1Serif = title1Sans.copy(fontFamily = FontFamily.Serif)
    val title1: TextStyle @Composable get() = if (OwnMeshTheme.colors.isDark) title1Sans else title1Serif
    private val title2Sans = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.SemiBold, fontSize = 22.sp, lineHeight = 28.sp, letterSpacing = (-0.4).sp)
    private val title2Serif = title2Sans.copy(fontFamily = FontFamily.Serif)
    val title2: TextStyle @Composable get() = if (OwnMeshTheme.colors.isDark) title2Sans else title2Serif
    val title3 = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.SemiBold, fontSize = 19.sp, lineHeight = 25.sp, letterSpacing = (-0.25).sp)
    val headline = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 22.sp, letterSpacing = (-0.15).sp)
    val body = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Normal, fontSize = 15.sp, lineHeight = 23.sp)
    val callout = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 21.sp)
    val subhead = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 13.sp, lineHeight = 18.sp)
    val caption = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 16.sp)
    val micro = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.1.sp)
    val metric = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.SemiBold, fontSize = 28.sp, lineHeight = 31.sp, letterSpacing = (-0.5).sp, fontFeatureSettings = "tnum")
    val mono = TextStyle(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Normal, fontSize = 13.sp, lineHeight = 19.sp, fontFeatureSettings = "tnum")
    val numeric = TextStyle(fontFamily = FontFamily.Default, fontWeight = FontWeight.Medium, fontSize = 13.sp, lineHeight = 18.sp, fontFeatureSettings = "tnum")
}

private val OwnMeshShapes = Shapes(
    extraSmall = RoundedCornerShape(OwnRadius.xs.dp),
    small = RoundedCornerShape(OwnRadius.sm.dp),
    medium = RoundedCornerShape(OwnRadius.md.dp),
    large = RoundedCornerShape(OwnRadius.lg.dp),
    extraLarge = RoundedCornerShape(OwnRadius.xl.dp),
)

@Composable
private fun materialTypography(): Typography = Typography(
    displayLarge = OwnMeshType.display,
    headlineLarge = OwnMeshType.title1,
    headlineMedium = OwnMeshType.title2,
    headlineSmall = OwnMeshType.title3,
    titleLarge = OwnMeshType.title2,
    titleMedium = OwnMeshType.headline,
    titleSmall = OwnMeshType.subhead,
    bodyLarge = OwnMeshType.body,
    bodyMedium = OwnMeshType.callout,
    bodySmall = OwnMeshType.caption,
    labelLarge = OwnMeshType.headline,
    labelMedium = OwnMeshType.subhead,
    labelSmall = OwnMeshType.micro,
)

@Composable
fun OwnMeshTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    reducedTransparency: Boolean = false,
    content: @Composable () -> Unit,
) {
    val colors = if (darkTheme) OwnMeshTokens.Dark else OwnMeshTokens.Light
    val materialColors = if (darkTheme) {
        darkColorScheme(
            primary = colors.accent,
            onPrimary = colors.inkOnAccent,
            primaryContainer = colors.accentSoft,
            onPrimaryContainer = colors.inkPrimary,
            secondary = colors.inverse,
            onSecondary = colors.inkInverse,
            background = colors.canvas,
            onBackground = colors.inkPrimary,
            surface = colors.card,
            onSurface = colors.inkPrimary,
            surfaceVariant = colors.subtle,
            onSurfaceVariant = colors.inkSecondary,
            surfaceContainer = colors.card,
            surfaceContainerHigh = colors.elevated,
            outline = colors.borderStrong,
            outlineVariant = colors.borderSubtle,
            error = colors.statusDanger,
            onError = Color.White,
            errorContainer = colors.statusDangerSoft,
            onErrorContainer = colors.statusDanger,
            scrim = colors.scrim,
        )
    } else {
        lightColorScheme(
            primary = colors.accent,
            onPrimary = colors.inkOnAccent,
            primaryContainer = colors.accentSoft,
            onPrimaryContainer = colors.inkPrimary,
            secondary = colors.inverse,
            onSecondary = colors.inkInverse,
            background = colors.canvas,
            onBackground = colors.inkPrimary,
            surface = colors.card,
            onSurface = colors.inkPrimary,
            surfaceVariant = colors.subtle,
            onSurfaceVariant = colors.inkSecondary,
            surfaceContainer = colors.card,
            surfaceContainerHigh = colors.elevated,
            outline = colors.borderStrong,
            outlineVariant = colors.borderSubtle,
            error = colors.statusDanger,
            onError = Color.White,
            errorContainer = colors.statusDangerSoft,
            onErrorContainer = colors.statusDanger,
            scrim = colors.scrim,
        )
    }
    CompositionLocalProvider(
        LocalOwnMeshColors provides colors,
        LocalOwnMeshReducedTransparency provides reducedTransparency,
    ) {
        MaterialTheme(
            colorScheme = materialColors,
            typography = materialTypography(),
            shapes = OwnMeshShapes,
            content = content,
        )
    }
}

/** Solid fallback for glass layers under reduced transparency (tokens.json glass.fallback). */
@Composable
fun glassColor(floating: Boolean): Color {
    val colors = OwnMeshTheme.colors
    val reduced = LocalOwnMeshReducedTransparency.current
    return if (reduced) {
        if (floating) colors.elevated else colors.card
    } else {
        if (floating) colors.glassFloat else colors.glassNav
    }
}
