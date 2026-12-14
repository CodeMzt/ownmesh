// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.components

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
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

    val Overview: ImageVector by lazy { icon("Overview", "M3,3h8v8h-8z M13,3h8v8h-8z M3,13h8v8h-8z M13,13h8v8h-8z") }
    val Devices: ImageVector by lazy { icon("Devices", "M4,5h16v11h-16z M2,18h20v2h-20z") }
    val Access: ImageVector by lazy { icon("Access", "M12,2l8,3v6c0,5 -3.4,8.6 -8,11c-4.6,-2.4 -8,-6 -8,-11v-6z M11,7h2v6h-2z M11,15h2v2h-2z", evenOdd = true) }
    val Remote: ImageVector by lazy { icon("Remote", "M3,4h18v12h-18z M8,18h8v2h-8z M10,16h4v2h-4z") }
    val Files: ImageVector by lazy { icon("Files", "M3,6h7l2,2h9v10h-18z") }
    val Settings: ImageVector by lazy { icon("Settings", "M4,6h16v2h-16z M7,4h3v6h-3z M4,11h16v2h-16z M14,9h3v6h-3z M4,16h16v2h-16z M9,14h3v6h-3z") }
    val Refresh: ImageVector by lazy { icon("Refresh", "M17.65,6.35A8,8 0 1,0 19.73,14h-2.08A6,6 0 1,1 12,6c1.66,0 3.14,0.69 4.22,1.78L13,11h7V4z") }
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
    val Logout: ImageVector by lazy { icon("Logout", "M10,4h-6v16h6v-2h-4v-12h4z M14,7l5,5 -5,5 -1.4,-1.4 2.6,-2.6h-8.2v-2h8.2l-2.6,-2.6z") }
    val Plus: ImageVector by lazy { icon("Plus", "M11,4h2v7h7v2h-7v7h-2v-7h-7v-2h7z") }
    val Touch: ImageVector by lazy { icon("Touch", "M11,2a3,3 0 0,1 3,3v6h2.5a2.5,2.5 0 0,1 2.4,3.2l-1.6,5.3a2,2 0 0,1 -1.9,1.5h-6.4a2,2 0 0,1 -1.7,-0.9l-3.3,-5.2a1.5,1.5 0 0,1 2.2,-2l1.8,1.6v-9.5a3,3 0 0,1 3,-3z") }
    val Key: ImageVector by lazy { icon("Key", "M14,3a7,7 0 1,0 -5.6,11.2L7,15.6V18h2.4l1.4,-1.4V19h2.4l2,-2v-2.6A7,7 0 0,0 14,3z M15,7h2v2h-2z", evenOdd = true) }
}
