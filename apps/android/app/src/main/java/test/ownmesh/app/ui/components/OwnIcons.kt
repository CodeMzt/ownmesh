// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.components

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp

/**
 * First-party 24 dp icon set drawn from inline vector paths (no external images, no icon
 * font dependency). Stroke/grid matches tokens.json iconGridPx=24.
 */
object OwnIcons {
    private fun icon(name: String, vararg paths: String, evenOdd: Boolean = false): ImageVector {
        val builder = ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        )
        for (d in paths) {
            builder.addPath(
                pathData = PathParser().parsePathString(d).toNodes(),
                pathFillType = if (evenOdd) PathFillType.EvenOdd else PathFillType.NonZero,
                fill = SolidColor(Color.Black),
            )
        }
        return builder.build()
    }

    private fun outline(name: String, d: String) = ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f)
        .addPath(
            pathData = PathParser().parsePathString(d).toNodes(),
            stroke = SolidColor(Color.Black),
            strokeLineWidth = 1.65f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        ).build()

    val Overview by lazy { outline("Overview", "M3 11L12 3L21 11V20H3ZM9 20V14H15V20") }
    val Devices by lazy { outline("Devices", "M11 16H3V4H19V7M7 20H11M8 16V20M14 10H21V21H14ZM17 18H18") }
    val Access by lazy { outline("Access", "M12 2L20 5V11Q20 18 12 22Q4 18 4 11V5ZM8.5 12L11 14.5L15.5 9.5") }
    val Remote by lazy { outline("Remote", "M9.4 17H4Q2 17 2 15V5Q2 3 4 3H20Q22 3 22 5V12M7 21H11M10 17V21M14 10L15 20L17.4 15.9L22 14.5ZM17.4 15.9L21.4 20.9") }
    val Files by lazy { outline("Files", "M2 7V5Q2 3 4 3H8L11 6H20Q22 6 22 8V18Q22 20 20 20H4Q2 20 2 18ZM2 10H22") }
    val Settings by lazy { outline("Settings", "M3 6H7M13 6H21M3 18H12M18 18H21M10 3A3 3 0 1 1 9.99 3M15 15A3 3 0 1 1 14.99 15") }
    val Inspect by lazy { outline("Inspect", "M10 3A7 7 0 1 1 9.99 3M15 15L21 21M7 10H13M10 7V13") }
    val Fit by lazy { outline("Fit", "M3 8V4H8M16 4H21V8M21 16V20H16M8 20H3V16M7 9H17V15H7Z") }
    val Refresh by lazy { outline("Refresh", "M20 10A8 8 0 1 0 19 16M20 4V10H14") }
    val Mesh by lazy { outline("Mesh", "M10 5L12 3A5.7 5.7 0 0 1 20 11L16 15A5.6 5.6 0 0 1 8 15M14 19L12 21A5.7 5.7 0 1 1 4 13L8 9A5.6 5.6 0 0 1 16 9") }
    val Forward by lazy { outline("Forward", "M3 12H21M14 5L21 12L14 19") }
    val Expand by lazy { outline("Expand", "M6 9L12 15L18 9") }
    val Check: ImageVector by lazy { icon("Check", "M9,16.17L4.83,12l-1.42,1.41L9,19 21,7l-1.41,-1.41z") }
    val Warning: ImageVector by lazy { icon("Warning", "M1,21h22L12,2z M11,10h2v6h-2z M11,17h2v2h-2z", evenOdd = true) }
    val Error: ImageVector by lazy { icon("Error", "M12,2a10,10 0 1,0 0,20a10,10 0 1,0 0,-20z M11,6h2v8h-2z M11,16h2v2h-2z", evenOdd = true) }
    val Info: ImageVector by lazy { icon("Info", "M12,2a10,10 0 1,0 0,20a10,10 0 1,0 0,-20z M11,10h2v7h-2z M11,7h2v2h-2z", evenOdd = true) }
    val Close: ImageVector by lazy { icon("Close", "M6.4,5l5.6,5.6 5.6,-5.6 1.4,1.4 -5.6,5.6 5.6,5.6 -1.4,1.4 -5.6,-5.6 -5.6,5.6 -1.4,-1.4 5.6,-5.6 -5.6,-5.6z") }
    val Copy: ImageVector by lazy { icon("Copy", "M8,8h11v12h-11z M5,4h11v2h-9v11h-2z") }
    val Play: ImageVector by lazy { icon("Play", "M7,5l12,7 -12,7z") }
    val Pause: ImageVector by lazy { icon("Pause", "M6,5h4v14h-4z M14,5h4v14h-4z") }
    val Lock: ImageVector by lazy { icon("Lock", "M6,11h12v9h-12z M8,11v-3a4,4 0 0,1 8,0v3h-2v-3a2,2 0 0,0 -4,0v3z", evenOdd = true) }
    val Clipboard: ImageVector by lazy { icon("Clipboard", "M7,4h10v3h3v13h-16v-13h3z M9,11h6v2h-6z M9,15h6v2h-6z", evenOdd = true) }
    val Keyboard: ImageVector by lazy { icon("Keyboard", "M2,6h20v12h-20z M4,8v2h2v-2z M8,8v2h2v-2z M12,8v2h2v-2z M16,8v2h2v-2z M18,12v2h2v-2z M4,12v2h2v-2z M8,12v2h2v-2z M12,12v2h2v-2z M7,16h10v1h-10z", evenOdd = true) }
    val Back: ImageVector by lazy { icon("Back", "M20,11h-12.2l4.6,-4.6 -1.4,-1.4 -7,7 7,7 1.4,-1.4 -4.6,-4.6h12.2z") }
    val ChevronRight: ImageVector by lazy { icon("ChevronRight", "M9,6l6,6 -6,6 -1.4,-1.4 4.6,-4.6 -4.6,-4.6z") }
    val Scroll: ImageVector by lazy { icon("Scroll", "M12,2l6,6 -1.4,1.4L12,4.8 7.4,9.4 6,8z M12,22l6,-6 -1.4,-1.4L12,19.2 7.4,14.6 6,16z") }
    val Logout: ImageVector by lazy { icon("Logout", "M10,4h-6v16h6v-2h-4v-12h4z M14,7l5,5 -5,5 -1.4,-1.4 2.6,-2.6h-8.2v-2h8.2l-2.6,-2.6z") }
    val Plus: ImageVector by lazy { icon("Plus", "M11,4h2v7h7v2h-7v7h-2v-7h-7v-2h7z") }
    val Touch: ImageVector by lazy { icon("Touch", "M11,2a3,3 0 0,1 3,3v6h2.5a2.5,2.5 0 0,1 2.4,3.2l-1.6,5.3a2,2 0 0,1 -1.9,1.5h-6.4a2,2 0 0,1 -1.7,-0.9l-3.3,-5.2a1.5,1.5 0 0,1 2.2,-2l1.8,1.6v-9.5a3,3 0 0,1 3,-3z") }
    val Key: ImageVector by lazy { icon("Key", "M14,3a7,7 0 1,0 -5.6,11.2L7,15.6V18h2.4l1.4,-1.4V19h2.4l2,-2v-2.6A7,7 0 0,0 14,3z M15,7h2v2h-2z", evenOdd = true) }
}
