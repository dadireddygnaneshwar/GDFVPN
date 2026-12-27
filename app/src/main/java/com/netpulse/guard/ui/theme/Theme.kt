package com.netpulse.guard.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

val OledBlack = Color(0xFF07090C)
val PanelSlate = Color(0xFF11161D)
val PanelElevated = Color(0xFF171E28)
val PanelStroke = Color(0xFF222C38)
val ShieldEmerald = Color(0xFF00E676)
val RadarCyan = Color(0xFF00E5FF)
val WarningAmber = Color(0xFFFFB300)
val BlockedCrimson = Color(0xFFFF3D57)
val TextPrimary = Color(0xFFECF2F8)
val TextSecondary = Color(0xFF8B99AA)
val TextMuted = Color(0xFF5A6778)

val MonoTabular = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontFeatureSettings = "tnum",
    letterSpacing = (-0.2).sp
)

private val NetPulseColorScheme = darkColorScheme(
    primary = ShieldEmerald,
    onPrimary = OledBlack,
    secondary = RadarCyan,
    onSecondary = OledBlack,
    tertiary = WarningAmber,
    onTertiary = OledBlack,
    error = BlockedCrimson,
    onError = Color.White,
    background = OledBlack,
    onBackground = TextPrimary,
    surface = PanelSlate,
    onSurface = TextPrimary,
    surfaceVariant = PanelElevated,
    onSurfaceVariant = TextSecondary,
    outline = PanelStroke
)

private val NetPulseTypography = Typography(
    headlineSmall = TextStyle(
        fontSize = 20.sp,
        fontWeight = FontWeight.Bold,
        color = TextPrimary,
        letterSpacing = (-0.3).sp
    ),
    titleMedium = TextStyle(
        fontSize = 15.sp,
        fontWeight = FontWeight.SemiBold,
        color = TextPrimary
    ),
    titleSmall = TextStyle(
        fontSize = 13.sp,
        fontWeight = FontWeight.SemiBold,
        color = TextPrimary
    ),
    bodyMedium = TextStyle(
        fontSize = 13.sp,
        color = TextPrimary
    ),
    bodySmall = TextStyle(
        fontSize = 11.5.sp,
        color = TextSecondary
    ),
    labelMedium = TextStyle(
        fontSize = 11.sp,
        fontWeight = FontWeight.Medium,
        color = TextSecondary
    ),
    labelSmall = TextStyle(
        fontSize = 10.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.4.sp,
        color = TextSecondary
    )
)

@Composable
fun NetPulseTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = NetPulseColorScheme,
        typography = NetPulseTypography,
        content = content
    )
}
