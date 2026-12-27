package com.netpulse.guard.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

// Lightweight in-house vector icons — replaces bloated material-icons-extended dependency.
object NetPulseIcons {
    val Radar: ImageVector by lazy {
        strokeIcon("Radar") {
            moveTo(12f, 3f)
            arcToRelative(9f, 9f, 0f, true, true, -0.01f, 0f)
            moveTo(12f, 7f)
            arcToRelative(5f, 5f, 0f, true, true, -0.01f, 0f)
            moveTo(12f, 12f)
            lineTo(18f, 6f)
        }
    }

    val Apps: ImageVector by lazy {
        strokeIcon("Apps") {
            moveTo(4f, 4f); lineTo(10f, 4f); lineTo(10f, 10f); lineTo(4f, 10f); close()
            moveTo(14f, 4f); lineTo(20f, 4f); lineTo(20f, 10f); lineTo(14f, 10f); close()
            moveTo(4f, 14f); lineTo(10f, 14f); lineTo(10f, 20f); lineTo(4f, 20f); close()
            moveTo(14f, 14f); lineTo(20f, 14f); lineTo(20f, 20f); lineTo(14f, 20f); close()
        }
    }

    val Shield: ImageVector by lazy {
        strokeIcon("Shield") {
            moveTo(12f, 2.5f)
            lineTo(4.5f, 5.7f)
            verticalLineTo(11f)
            curveTo(4.5f, 15.8f, 7.6f, 20f, 12f, 21.5f)
            curveTo(16.4f, 20f, 19.5f, 15.8f, 19.5f, 11f)
            verticalLineTo(5.7f)
            close()
            moveTo(9f, 12f)
            lineTo(11.1f, 14.1f)
            lineTo(15.2f, 9.8f)
        }
    }

    val Engine: ImageVector by lazy {
        strokeIcon("Engine") {
            moveTo(4f, 7f); lineTo(20f, 7f)
            moveTo(4f, 12f); lineTo(20f, 12f)
            moveTo(4f, 17f); lineTo(20f, 17f)
            moveTo(8f, 5f); lineTo(8f, 9f)
            moveTo(15f, 10f); lineTo(15f, 14f)
            moveTo(10f, 15f); lineTo(10f, 19f)
        }
    }

    val Power: ImageVector by lazy {
        strokeIcon("Power") {
            moveTo(12f, 3f); lineTo(12f, 11f)
            moveTo(7.1f, 6.5f)
            arcToRelative(7f, 7f, 0f, true, false, 9.8f, 0f)
        }
    }

    val Wifi: ImageVector by lazy {
        strokeIcon("Wifi") {
            moveTo(2.5f, 9f)
            curveTo(8f, 4.2f, 16f, 4.2f, 21.5f, 9f)
            moveTo(6f, 12.6f)
            curveTo(9.5f, 9.6f, 14.5f, 9.6f, 18f, 12.6f)
            moveTo(9.4f, 16.2f)
            curveTo(10.9f, 15f, 13.1f, 15f, 14.6f, 16.2f)
            moveTo(12f, 19.2f); lineTo(12.01f, 19.2f)
        }
    }

    val Cellular: ImageVector by lazy {
        strokeIcon("Cellular") {
            moveTo(5f, 19f); lineTo(5f, 16f)
            moveTo(9.5f, 19f); lineTo(9.5f, 13f)
            moveTo(14f, 19f); lineTo(14f, 9.5f)
            moveTo(18.5f, 19f); lineTo(18.5f, 5.5f)
        }
    }

    val ScreenOff: ImageVector by lazy {
        strokeIcon("ScreenOff") {
            moveTo(19f, 14.5f)
            arcToRelative(7.5f, 7.5f, 0f, true, true, -9.5f, -9.5f)
            arcToRelative(6f, 6f, 0f, false, false, 9.5f, 9.5f)
            close()
        }
    }

    val Search: ImageVector by lazy {
        strokeIcon("Search") {
            moveTo(11f, 4.5f)
            arcToRelative(6.5f, 6.5f, 0f, true, true, -0.01f, 0f)
            moveTo(15.8f, 15.8f); lineTo(20f, 20f)
        }
    }

    val Plus: ImageVector by lazy {
        strokeIcon("Plus") {
            moveTo(12f, 5f); lineTo(12f, 19f)
            moveTo(5f, 12f); lineTo(19f, 12f)
        }
    }

    val Close: ImageVector by lazy {
        strokeIcon("Close") {
            moveTo(6f, 6f); lineTo(18f, 18f)
            moveTo(18f, 6f); lineTo(6f, 18f)
        }
    }

    val Trash: ImageVector by lazy {
        strokeIcon("Trash") {
            moveTo(4f, 7f); lineTo(20f, 7f)
            moveTo(9f, 7f); lineTo(9f, 4.5f); lineTo(15f, 4.5f); lineTo(15f, 7f)
            moveTo(6.5f, 7f); lineTo(7.5f, 20f); lineTo(16.5f, 20f); lineTo(17.5f, 7f)
        }
    }

    val Warning: ImageVector by lazy {
        strokeIcon("Warning") {
            moveTo(12f, 3.5f); lineTo(21f, 19.5f); lineTo(3f, 19.5f); close()
            moveTo(12f, 9.5f); lineTo(12f, 14f)
            moveTo(12f, 16.8f); lineTo(12.01f, 16.8f)
        }
    }

    val Download: ImageVector by lazy {
        strokeIcon("Download") {
            moveTo(12f, 4f); lineTo(12f, 15f)
            moveTo(7.5f, 11f); lineTo(12f, 15.5f); lineTo(16.5f, 11f)
            moveTo(4.5f, 19.5f); lineTo(19.5f, 19.5f)
        }
    }

    val Upload: ImageVector by lazy {
        strokeIcon("Upload") {
            moveTo(12f, 15f); lineTo(12f, 4f)
            moveTo(7.5f, 8.5f); lineTo(12f, 4f); lineTo(16.5f, 8.5f)
            moveTo(4.5f, 19.5f); lineTo(19.5f, 19.5f)
        }
    }

    private fun strokeIcon(
        name: String,
        builder: androidx.compose.ui.graphics.vector.PathBuilder.() -> Unit
    ): ImageVector = ImageVector.Builder(
        name = name,
        defaultWidth = 24.dp,
        defaultHeight = 24.dp,
        viewportWidth = 24f,
        viewportHeight = 24f
    ).apply {
        path(
            fill = null,
            stroke = SolidColor(Color.White),
            strokeLineWidth = 1.9f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
            pathBuilder = builder
        )
    }.build()
}
