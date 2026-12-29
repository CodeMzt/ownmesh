// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color

/**
 * OwnMesh design tokens mapped from contracts/design/tokens.json v1.0.0 (docs/design/06).
 * Never use raw hex in feature UI; always resolve through [OwnMeshTheme.colors].
 * Dynamic color (Material You) is intentionally disabled; Material purple is never used.
 */
@Immutable
data class OwnMeshColors(
    val isDark: Boolean,
    // 3.1 Neutral surfaces and ink
    val canvas: Color,
    val card: Color,
    val elevated: Color,
    val subtle: Color,
    val hover: Color,
    val inverse: Color,
    val inkInverse: Color,
    val inkOnAccent: Color,
    val inkPrimary: Color,
    val inkSecondary: Color,
    val inkTertiary: Color,
    val inkDisabled: Color,
    val borderSubtle: Color,
    val borderStrong: Color,
    val scrim: Color,
    val skeletonBase: Color,
    val skeletonHighlight: Color,
    // 3.2 Accent, data, status
    val accent: Color,
    val accentHover: Color,
    val accentSoft: Color,
    val focusRing: Color,
    val dataDownload: Color,
    val dataUpload: Color,
    val dataNeutral: Color,
    val statusOk: Color,
    val statusOkDot: Color,
    val statusOkSoft: Color,
    val statusWarn: Color,
    val statusWarnSoft: Color,
    val statusDanger: Color,
    val statusDangerSoft: Color,
    val statusInfo: Color,
    val statusInfoSoft: Color,
    // Glass (nav / floating layers only; solid fallback under reduced transparency)
    val glassNav: Color,
    val glassFloat: Color,
    val glassEdge: Color,
)

object OwnMeshTokens {
    val version: String = "1.0.0"

    val Light = OwnMeshColors(
        isDark = false,
        canvas = Color(0xFFFAFBF9),
        card = Color(0xFFFFFFFF),
        elevated = Color(0xFFFFFFFF),
        subtle = Color(0xFFEFF2F6),
        hover = Color(0xFFF2F5FA),
        inverse = Color(0xFF1B222C),
        inkInverse = Color(0xFFFFFFFF),
        inkOnAccent = Color(0xFFFFFFFF),
        inkPrimary = Color(0xFF1B222C),
        inkSecondary = Color(0xFF505C68),
        inkTertiary = Color(0xFF606C77),
        inkDisabled = Color(0xFF9DA6B1),
        borderSubtle = Color(0x1F1B222C),
        borderStrong = Color(0x471B222C),
        scrim = Color(0x57151B25),
        skeletonBase = Color(0xFFE4E8EE),
        skeletonHighlight = Color(0xFFDADFE7),
        accent = Color(0xFF193FB7),
        accentHover = Color(0xFF102D94),
        accentSoft = Color(0xFFE9EFFE),
        focusRing = Color(0xFF193FB7),
        dataDownload = Color(0xFF193FB7),
        dataUpload = Color(0xFF086E64),
        dataNeutral = Color(0xFF626D79),
        statusOk = Color(0xFF086E64),
        statusOkDot = Color(0xFF08796C),
        statusOkSoft = Color(0xFFE6F7F3),
        statusWarn = Color(0xFF935106),
        statusWarnSoft = Color(0xFFFFF6E6),
        statusDanger = Color(0xFFAA333F),
        statusDangerSoft = Color(0xFFFFF0F2),
        statusInfo = Color(0xFF193FB7),
        statusInfoSoft = Color(0xFFE9EFFE),
        glassNav = Color(0xF0FAFBF9),
        glassFloat = Color(0xF7FFFFFF),
        glassEdge = Color(0xDBFFFFFF),
    )

    val Dark = OwnMeshColors(
        isDark = true,
        canvas = Color(0xFF141515),
        card = Color(0xFF202121),
        elevated = Color(0xFF282928),
        subtle = Color(0xFF292A29),
        hover = Color(0xFF2C2D2B),
        inverse = Color(0xFFF8F5EB),
        inkInverse = Color(0xFF141515),
        inkOnAccent = Color(0xFF1F140E),
        inkPrimary = Color(0xFFF8F5EB),
        inkSecondary = Color(0xFFBEBFB9),
        inkTertiary = Color(0xFFAEAFAA),
        inkDisabled = Color(0xFF777A77),
        borderSubtle = Color(0x24F8F5EB),
        borderStrong = Color(0x4AF8F5EB),
        scrim = Color(0x94000000),
        skeletonBase = Color(0xFF262727),
        skeletonHighlight = Color(0xFF333430),
        accent = Color(0xFFFF7955),
        accentHover = Color(0xFFFF987B),
        accentSoft = Color(0xFF39251F),
        focusRing = Color(0xFFFF987B),
        dataDownload = Color(0xFFFF7955),
        dataUpload = Color(0xFF84D2B7),
        dataNeutral = Color(0xFFA1ABA9),
        statusOk = Color(0xFF84D2B7),
        statusOkDot = Color(0xFF84D2B7),
        statusOkSoft = Color(0xFF17302A),
        statusWarn = Color(0xFFF7CB7C),
        statusWarnSoft = Color(0xFF372C1A),
        statusDanger = Color(0xFFFFA58F),
        statusDangerSoft = Color(0xFF3D2026),
        statusInfo = Color(0xFFFF916F),
        statusInfoSoft = Color(0xFF39251F),
        glassNav = Color(0xF0141515),
        glassFloat = Color(0xF7202121),
        glassEdge = Color(0x1CFFFFFF),
    )
}

/** Ordered highlight, body, depth and shadow stops for Focus's connection threads. */
internal enum class ThreadInk(val light: Color, val body: Color, val deep: Color, val shadow: Color) {
    Desktop(Color(0xFFFFC597), Color(0xFFFF734F), Color(0xFFC6371B), Color(0xFF632C25)),
    Files(Color(0xFFD5F9CB), Color(0xFF86DFB7), Color(0xFF23806B), Color(0xFF183F37)),
    Unavailable(Color(0xFFD5D5CB), Color(0xFF94988F), Color(0xFF5A6059), Color(0xFF303330)),
}

/** Spacing scale on a 4 dp grid (tokens.json spacing.scale + usage). */
object OwnSpacing {
    val none = 0
    val hairline = 2
    val xs = 4
    val sm = 8
    val md = 12
    val lg = 16
    val xl = 20
    val xxl = 24
    val xxxl = 32
    val huge = 40
    val giant = 48
    val massive = 64
}

/** Radii from tokens.json radius (dp). */
object OwnRadius {
    val xs = 6
    val sm = 10
    val md = 14
    val lg = 18
    val xl = 24
    val pill = 999
}

/** Touch targets: minimum hit area 44 dp, primary button 48–52 dp, list row >= 52 dp. */
object OwnSizing {
    const val minTouch = 44
    const val primaryButtonHeight = 50
    const val fieldHeight = 50
    const val listRowMinHeight = 52
    const val bottomTabHeight = 56
    const val statusPillHeight = 24
    const val icon = 22
}
