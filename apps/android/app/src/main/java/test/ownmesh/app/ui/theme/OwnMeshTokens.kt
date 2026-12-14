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
        canvas = Color(0xFFFAF9F6),
        card = Color(0xFFFFFFFF),
        elevated = Color(0xFFFFFFFF),
        subtle = Color(0xFFF2F0EB),
        hover = Color(0xFFF6F5F1),
        inverse = Color(0xFF141413),
        inkInverse = Color(0xFFFAF9F6),
        inkPrimary = Color(0xFF141413),
        inkSecondary = Color(0xFF575651),
        inkTertiary = Color(0xFF75726B),
        inkDisabled = Color(0xFFA9A6A0),
        borderSubtle = Color(0x16141413),
        borderStrong = Color(0x29141413),
        scrim = Color(0x47141413),
        skeletonBase = Color(0xFFEAE8E2),
        skeletonHighlight = Color(0xFFDEDBD3),
        accent = Color(0xFF0066CC),
        accentHover = Color(0xFF005BBF),
        accentSoft = Color(0x170066CC),
        focusRing = Color(0x470066CC),
        dataDownload = Color(0xFF0066CC),
        dataUpload = Color(0xFF167647),
        dataNeutral = Color(0xFF7B8A99),
        statusOk = Color(0xFF167647),
        statusOkDot = Color(0xFF28A745),
        statusOkSoft = Color(0xFFEFF9F3),
        statusWarn = Color(0xFFB45309),
        statusWarnSoft = Color(0xFFFEF7EC),
        statusDanger = Color(0xFFD92D20),
        statusDangerSoft = Color(0xFFFEF2F2),
        statusInfo = Color(0xFF0066CC),
        statusInfoSoft = Color(0xFFEEF6FF),
        glassNav = Color(0xC7FFFFFF),
        glassFloat = Color(0xE0FFFFFF),
        glassEdge = Color(0xDBFFFFFF),
    )

    val Dark = OwnMeshColors(
        isDark = true,
        canvas = Color(0xFF0F0F10),
        card = Color(0xFF18181A),
        elevated = Color(0xFF202023),
        subtle = Color(0xFF242428),
        hover = Color(0xFF202024),
        inverse = Color(0xFFF2F0EA),
        inkInverse = Color(0xFF141413),
        inkPrimary = Color(0xFFF4F3EF),
        inkSecondary = Color(0xFFA3A29D),
        inkTertiary = Color(0xFF8C8B86),
        inkDisabled = Color(0xFF5C5B57),
        borderSubtle = Color(0x14FFFFFF),
        borderStrong = Color(0x29FFFFFF),
        scrim = Color(0x8F000000),
        skeletonBase = Color(0xFF232327),
        skeletonHighlight = Color(0xFF2C2C31),
        accent = Color(0xFF4DA3FF),
        accentHover = Color(0xFF74B8FF),
        accentSoft = Color(0x244DA3FF),
        focusRing = Color(0x4D4DA3FF),
        dataDownload = Color(0xFF4DA3FF),
        dataUpload = Color(0xFF44D082),
        dataNeutral = Color(0xFF8A99AD),
        statusOk = Color(0xFF44D082),
        statusOkDot = Color(0xFF34C759),
        statusOkSoft = Color(0xFF132A1F),
        statusWarn = Color(0xFFF5B041),
        statusWarnSoft = Color(0xFF2B2214),
        statusDanger = Color(0xFFFF6961),
        statusDangerSoft = Color(0xFF2E1A1B),
        statusInfo = Color(0xFF4DA3FF),
        statusInfoSoft = Color(0xFF14263B),
        glassNav = Color(0xC21A1A1D),
        glassFloat = Color(0xE0202024),
        glassEdge = Color(0x1CFFFFFF),
    )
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
