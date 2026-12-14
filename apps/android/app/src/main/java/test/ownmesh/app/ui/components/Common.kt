// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.delay
import test.ownmesh.app.R
import test.ownmesh.app.domain.AuthOutcome
import test.ownmesh.app.domain.StepUpDialogState
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import test.ownmesh.app.ui.theme.glassColor
import androidx.compose.ui.res.stringResource
import kotlin.math.cos
import kotlin.math.sin

/** OwnMesh Orbit brand mark drawn natively (open ring + accent node), never an external image. */
@Composable
fun BrandMark(modifier: Modifier = Modifier, size: Dp = 40.dp, inkOverride: Color? = null, accentOverride: Color? = null) {
    val colors = OwnMeshTheme.colors
    val ink = inkOverride ?: colors.inkPrimary
    val accent = accentOverride ?: colors.accent
    Canvas(modifier.size(size).semantics { contentDescription = "OwnMesh" }) {
        val stroke = this.size.minDimension * 0.085f
        val radius = (this.size.minDimension - stroke) / 2f * 0.80f
        val cx = this.size.width / 2f
        val cy = this.size.height / 2f
        drawArc(
            color = ink,
            startAngle = -38f,
            sweepAngle = 300f,
            useCenter = false,
            topLeft = Offset(cx - radius, cy - radius),
            size = Size(radius * 2, radius * 2),
            style = Stroke(width = stroke, cap = StrokeCap.Round),
        )
        val angle = Math.toRadians(-38.0)
        val nx = cx + radius * cos(angle).toFloat()
        val ny = cy + radius * sin(angle).toFloat()
        drawCircle(color = accent, radius = stroke * 1.45f, center = Offset(nx, ny))
    }
}

@Composable
fun BrandLockup(modifier: Modifier = Modifier, markSize: Dp = 34.dp, textStyle: androidx.compose.ui.text.TextStyle = OwnMeshType.title2) {
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        BrandMark(size = markSize)
        Spacer(Modifier.width(10.dp))
        Text("OwnMesh", style = textStyle, color = OwnMeshTheme.colors.inkPrimary)
    }
}

enum class PillTone { OK, WARN, DANGER, NEUTRAL, INFO }

@Composable
fun StatusPill(text: String, tone: PillTone, modifier: Modifier = Modifier) {
    val c = OwnMeshTheme.colors
    val (bg, fg) = when (tone) {
        PillTone.OK -> c.statusOkSoft to c.statusOk
        PillTone.WARN -> c.statusWarnSoft to c.statusWarn
        PillTone.DANGER -> c.statusDangerSoft to c.statusDanger
        PillTone.INFO -> c.statusInfoSoft to c.statusInfo
        PillTone.NEUTRAL -> c.subtle to c.inkSecondary
    }
    Row(
        modifier
            .heightIn(min = 24.dp)
            .clip(RoundedCornerShape(999.dp))
            .background(bg)
            .padding(horizontal = 10.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(if (tone == PillTone.NEUTRAL) Color.Transparent else fg)
                .then(if (tone == PillTone.NEUTRAL) Modifier.border(1.dp, fg, CircleShape) else Modifier),
        )
        Spacer(Modifier.width(6.dp))
        Text(text, style = OwnMeshType.caption.copy(fontWeight = FontWeight.Medium), color = fg, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

enum class NoticeTone { INFO, OK, WARN, DANGER }

@Composable
fun Notice(
    text: String,
    tone: NoticeTone = NoticeTone.INFO,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
    icon: ImageVector? = null,
) {
    val c = OwnMeshTheme.colors
    val (bg, fg) = when (tone) {
        NoticeTone.INFO -> c.statusInfoSoft to c.statusInfo
        NoticeTone.OK -> c.statusOkSoft to c.statusOk
        NoticeTone.WARN -> c.statusWarnSoft to c.statusWarn
        NoticeTone.DANGER -> c.statusDangerSoft to c.statusDanger
    }
    val resolvedIcon = icon ?: when (tone) {
        NoticeTone.INFO -> OwnIcons.Info
        NoticeTone.OK -> OwnIcons.Check
        NoticeTone.WARN -> OwnIcons.Warning
        NoticeTone.DANGER -> OwnIcons.Error
    }
    Row(
        modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(bg)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(resolvedIcon, contentDescription = null, tint = fg, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(10.dp))
        Text(text, style = OwnMeshType.callout, color = c.inkPrimary, modifier = Modifier.weight(1f))
        if (actionLabel != null && onAction != null) {
            Spacer(Modifier.width(8.dp))
            Text(
                actionLabel,
                style = OwnMeshType.subhead.copy(fontWeight = FontWeight.SemiBold),
                color = fg,
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .clickable(role = Role.Button, onClick = onAction)
                    .padding(horizontal = 8.dp, vertical = 8.dp),
            )
        }
    }
}

@Composable
fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    loading: Boolean = false,
) {
    val c = OwnMeshTheme.colors
    Button(
        onClick = onClick,
        enabled = enabled && !loading,
        modifier = modifier.heightIn(min = 50.dp).alpha(if (enabled || loading) 1f else 0.55f),
        shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = c.inverse,
            contentColor = c.inkInverse,
            disabledContainerColor = c.subtle,
            disabledContentColor = c.inkDisabled,
        ),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 22.dp, vertical = 12.dp),
    ) {
        if (loading) {
            CircularProgressIndicator(Modifier.size(16.dp), color = c.inkInverse, strokeWidth = 2.dp)
            Spacer(Modifier.width(10.dp))
        }
        Text(text, style = OwnMeshType.headline, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun SecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    destructive: Boolean = false,
    leadingIcon: ImageVector? = null,
) {
    val c = OwnMeshTheme.colors
    val border = BorderStroke(1.dp, if (destructive) c.borderStrong else c.borderStrong)
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.heightIn(min = 46.dp).alpha(if (enabled) 1f else 0.5f),
        shape = RoundedCornerShape(999.dp),
        border = border,
        colors = ButtonDefaults.buttonColors(
            containerColor = c.card,
            contentColor = if (destructive) c.statusDanger else c.inkPrimary,
            disabledContainerColor = c.subtle,
            disabledContentColor = c.inkDisabled,
        ),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 18.dp, vertical = 10.dp),
    ) {
        if (leadingIcon != null) {
            Icon(leadingIcon, contentDescription = null, modifier = Modifier.size(17.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(text, style = OwnMeshType.headline, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun TextLink(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, color: Color? = null) {
    val c = OwnMeshTheme.colors
    Text(
        text,
        style = OwnMeshType.subhead.copy(fontWeight = FontWeight.SemiBold),
        color = (color ?: c.accent).let { if (enabled) it else c.inkDisabled },
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 8.dp),
    )
}

@Composable
fun OwnMeshCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    padding: Dp = 16.dp,
    containerColor: Color? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = OwnMeshTheme.colors
    val shape = RoundedCornerShape(14.dp)
    val base = modifier
        .fillMaxWidth()
        .clip(shape)
        .background(containerColor ?: c.card)
        .border(1.dp, c.borderSubtle, shape)
    val clickable = if (onClick != null) base.clickable(role = Role.Button, onClick = onClick) else base
    Column(clickable.padding(padding), content = content)
}

@Composable
fun GlassBar(
    modifier: Modifier = Modifier,
    floating: Boolean = false,
    shape: RoundedCornerShape = RoundedCornerShape(18.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = OwnMeshTheme.colors
    Column(
        modifier
            .clip(shape)
            .background(glassColor(floating))
            .border(1.dp, c.glassEdge, shape),
        content = content,
    )
}

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text.uppercase(),
        style = OwnMeshType.micro.copy(letterSpacing = androidx.compose.ui.unit.TextUnit(0.6f, androidx.compose.ui.unit.TextUnitType.Sp)),
        color = OwnMeshTheme.colors.inkTertiary,
        modifier = modifier.padding(top = 8.dp, bottom = 8.dp, start = 4.dp),
    )
}

@Composable
fun OwnTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    helper: String? = null,
    error: String? = null,
    isPassword: Boolean = false,
    keyboardType: KeyboardType = KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Next,
    singleLine: Boolean = true,
    minLines: Int = 1,
    enabled: Boolean = true,
    showLabel: String = stringResource(R.string.common_show),
    hideLabel: String = stringResource(R.string.common_hide),
    leadingIcon: ImageVector? = null,
) {
    val c = OwnMeshTheme.colors
    var revealed by remember { mutableStateOf(false) }
    Column(modifier.fillMaxWidth()) {
        Text(label, style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            enabled = enabled,
            singleLine = singleLine,
            minLines = minLines,
            modifier = Modifier.fillMaxWidth(),
            textStyle = OwnMeshType.body.copy(color = c.inkPrimary),
            placeholder = placeholder?.let { { Text(it, style = OwnMeshType.body, color = c.inkTertiary) } },
            leadingIcon = leadingIcon?.let { { Icon(it, contentDescription = null, tint = c.inkTertiary, modifier = Modifier.size(19.dp)) } },
            trailingIcon = if (isPassword) {
                {
                    TextLink(
                        text = if (revealed) hideLabel else showLabel,
                        onClick = { revealed = !revealed },
                    )
                }
            } else null,
            visualTransformation = if (isPassword && !revealed) PasswordVisualTransformation() else VisualTransformation.None,
            keyboardOptions = KeyboardOptions(keyboardType = keyboardType, imeAction = imeAction),
            shape = RoundedCornerShape(10.dp),
            isError = error != null,
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = c.accent,
                unfocusedBorderColor = c.borderStrong,
                disabledBorderColor = c.borderSubtle,
                errorBorderColor = c.statusDanger,
                focusedContainerColor = c.card,
                unfocusedContainerColor = c.card,
                disabledContainerColor = c.subtle,
                errorContainerColor = c.card,
                cursorColor = c.accent,
                focusedTextColor = c.inkPrimary,
                unfocusedTextColor = c.inkPrimary,
                disabledTextColor = c.inkDisabled,
                errorTextColor = c.inkPrimary,
            ),
        )
        if (error != null) {
            Text(error, style = OwnMeshType.caption, color = c.statusDanger, modifier = Modifier.padding(top = 5.dp, start = 2.dp))
        } else if (helper != null) {
            Text(helper, style = OwnMeshType.caption, color = c.inkSecondary, modifier = Modifier.padding(top = 5.dp, start = 2.dp))
        }
    }
}

data class Segment(val key: String, val label: String)

@Composable
fun Segmented(
    options: List<Segment>,
    selectedKey: String?,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val c = OwnMeshTheme.colors
    Row(
        modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(999.dp))
            .background(c.subtle)
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        for (option in options) {
            val selected = option.key == selectedKey
            Box(
                Modifier
                    .weight(1f)
                    .heightIn(min = 40.dp)
                    .clip(RoundedCornerShape(999.dp))
                    .background(if (selected) c.card else Color.Transparent)
                    .then(if (selected) Modifier.border(1.dp, c.borderStrong, RoundedCornerShape(999.dp)) else Modifier)
                    .clickable(enabled = enabled, role = Role.RadioButton) { onSelect(option.key) }
                    .padding(horizontal = 8.dp, vertical = 8.dp)
                    .alpha(if (enabled) 1f else 0.55f),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    option.label,
                    style = OwnMeshType.subhead.copy(fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium),
                    color = if (selected) c.inkPrimary else c.inkSecondary,
                    textAlign = TextAlign.Center,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
fun ChipButton(text: String, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val c = OwnMeshTheme.colors
    val shape = RoundedCornerShape(999.dp)
    Box(
        modifier
            .heightIn(min = 44.dp)
            .clip(shape)
            .background(if (selected) c.accentSoft else c.card)
            .border(1.dp, if (selected) c.accent else c.borderSubtle, shape)
            .clickable(enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 8.dp)
            .alpha(if (enabled) 1f else 0.5f),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text,
            style = OwnMeshType.subhead.copy(fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium),
            color = if (selected) c.accent else c.inkPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun EmptyState(
    icon: ImageVector,
    title: String,
    body: String,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    val c = OwnMeshTheme.colors
    Column(
        modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 28.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            Modifier.size(56.dp).clip(CircleShape).background(c.subtle),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(26.dp))
        }
        Spacer(Modifier.height(14.dp))
        Text(title, style = OwnMeshType.title3, color = c.inkPrimary, textAlign = TextAlign.Center)
        Spacer(Modifier.height(6.dp))
        Text(body, style = OwnMeshType.callout, color = c.inkSecondary, textAlign = TextAlign.Center)
        if (actionLabel != null && onAction != null) {
            Spacer(Modifier.height(14.dp))
            PrimaryButton(actionLabel, onAction)
        }
    }
}

@Composable
fun KeyValueRow(label: String, value: String, modifier: Modifier = Modifier, mono: Boolean = false) {
    val c = OwnMeshTheme.colors
    Row(modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.Top) {
        Text(label, style = OwnMeshType.callout, color = c.inkSecondary, modifier = Modifier.weight(0.42f))
        Spacer(Modifier.width(8.dp))
        Text(
            value,
            style = if (mono) OwnMeshType.mono else OwnMeshType.callout.copy(fontWeight = FontWeight.Medium),
            color = c.inkPrimary,
            modifier = Modifier.weight(0.58f),
        )
    }
}

@Composable
fun TopBar(title: String, onBack: (() -> Unit)? = null, actions: @Composable RowScope.() -> Unit = {}) {
    val c = OwnMeshTheme.colors
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (onBack != null) {
            IconButton(onClick = onBack) {
                Icon(OwnIcons.Back, contentDescription = stringResource(R.string.common_back), tint = c.inkPrimary)
            }
        } else {
            Spacer(Modifier.width(8.dp))
        }
        Text(
            title,
            style = OwnMeshType.title2,
            color = c.inkPrimary,
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        actions()
    }
}

@Composable
fun CardTitleRow(title: String, trailing: @Composable (() -> Unit)? = null) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(title, style = OwnMeshType.title3, color = OwnMeshTheme.colors.inkPrimary, modifier = Modifier.weight(1f))
        if (trailing != null) trailing()
    }
}

/** Single modal step-up dialog (docs/design/07 §2.6, 06 §8.6). Password never leaves this composable. */
@Composable
fun StepUpDialog(
    state: StepUpDialogState,
    actionLabel: String,
    trustedDeviceOnly: Boolean,
    onCancel: () -> Unit,
    onSubmit: (password: String, code: String) -> Unit,
) {
    if (!state.visible) return
    val c = OwnMeshTheme.colors
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var countdown by remember { mutableIntStateOf(state.retryAfterSeconds ?: 0) }

    LaunchedEffect(state.clearNonce) {
        if (state.clearNonce > 0) password = ""
    }
    LaunchedEffect(state.retryAfterSeconds) {
        countdown = state.retryAfterSeconds ?: 0
        while (countdown > 0) {
            delay(1000)
            countdown -= 1
        }
    }
    val canSubmit = password.isNotEmpty() && !state.busy && countdown <= 0

    Dialog(
        onDismissRequest = { if (!state.busy) onCancel() },
        properties = DialogProperties(usePlatformDefaultWidth = false, dismissOnBackPress = !state.busy, dismissOnClickOutside = !state.busy),
    ) {
        Column(
            Modifier
                .padding(horizontal = 18.dp)
                .widthIn(max = 480.dp)
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(c.card)
                .border(1.dp, c.borderSubtle, RoundedCornerShape(18.dp))
                .padding(20.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(34.dp).clip(CircleShape).background(c.accentSoft), contentAlignment = Alignment.Center) {
                    Icon(OwnIcons.Lock, contentDescription = null, tint = c.accent, modifier = Modifier.size(18.dp))
                }
                Spacer(Modifier.width(10.dp))
                Text(stringResource(R.string.step_up_title), style = OwnMeshType.title2, color = c.inkPrimary)
            }
            Spacer(Modifier.height(12.dp))
            Text(stringResource(R.string.step_up_body, actionLabel), style = OwnMeshType.callout, color = c.inkSecondary)
            if (trustedDeviceOnly) {
                Spacer(Modifier.height(8.dp))
                Notice(stringResource(R.string.step_up_trusted_note), NoticeTone.INFO)
            }
            if (state.inlineError != null) {
                Spacer(Modifier.height(12.dp))
                val (msg, tone) = when (state.inlineError) {
                    AuthOutcome.STEP_UP_INLINE_FAILED -> stringResource(R.string.errors_stepUpFailed) to NoticeTone.DANGER
                    AuthOutcome.INLINE_RATE_LIMITED -> stringResource(R.string.errors_rateLimited) to NoticeTone.WARN
                    AuthOutcome.INLINE_VERIFIER_UPGRADE -> stringResource(R.string.errors_verifierUpgradeFailed) to NoticeTone.WARN
                    AuthOutcome.INLINE_TRANSIENT -> stringResource(R.string.errors_networkUnreachable) to NoticeTone.WARN
                    else -> stringResource(R.string.errors_generic) to NoticeTone.DANGER
                }
                Notice(msg, tone)
            }
            if (countdown > 0) {
                Spacer(Modifier.height(8.dp))
                Text(stringResource(R.string.step_up_retry_in, countdown), style = OwnMeshType.caption, color = c.statusWarn)
            }
            Spacer(Modifier.height(14.dp))
            OwnTextField(
                value = password,
                onValueChange = { password = it },
                label = stringResource(R.string.step_up_password_label),
                isPassword = true,
                enabled = !state.busy,
                keyboardType = KeyboardType.Password,
                imeAction = ImeAction.Next,
            )
            Spacer(Modifier.height(12.dp))
            OwnTextField(
                value = code,
                onValueChange = { code = it.filter { ch -> ch.isDigit() }.take(8) },
                label = stringResource(R.string.step_up_code_label),
                placeholder = stringResource(R.string.step_up_code_placeholder),
                enabled = !state.busy,
                keyboardType = KeyboardType.NumberPassword,
                imeAction = ImeAction.Done,
            )
            Spacer(Modifier.height(18.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SecondaryButton(
                    text = stringResource(R.string.common_cancel),
                    onClick = onCancel,
                    enabled = !state.busy,
                    modifier = Modifier.weight(1f),
                )
                PrimaryButton(
                    text = if (state.busy) stringResource(R.string.step_up_working) else stringResource(R.string.step_up_submit),
                    onClick = { if (canSubmit) onSubmit(password, code) },
                    enabled = canSubmit,
                    loading = state.busy,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
fun ConfirmDialog(
    title: String,
    body: String,
    confirmLabel: String,
    destructive: Boolean,
    busy: Boolean,
    typed: String?,
    typedLabel: String?,
    typedMatches: Boolean,
    onTyped: (String) -> Unit,
    onCancel: () -> Unit,
    onConfirm: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    Dialog(
        onDismissRequest = { if (!busy) onCancel() },
        properties = DialogProperties(usePlatformDefaultWidth = false, dismissOnBackPress = !busy, dismissOnClickOutside = !busy),
    ) {
        Column(
            Modifier
                .padding(horizontal = 18.dp)
                .widthIn(max = 480.dp)
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(c.card)
                .border(1.dp, c.borderSubtle, RoundedCornerShape(18.dp))
                .padding(20.dp),
        ) {
            Text(title, style = OwnMeshType.title2, color = c.inkPrimary)
            Spacer(Modifier.height(10.dp))
            Text(body, style = OwnMeshType.callout, color = c.inkSecondary)
            if (typedLabel != null && typed != null) {
                Spacer(Modifier.height(14.dp))
                OwnTextField(
                    value = typed,
                    onValueChange = onTyped,
                    label = typedLabel,
                    enabled = !busy,
                    keyboardType = KeyboardType.Ascii,
                    imeAction = ImeAction.Done,
                )
            }
            Spacer(Modifier.height(18.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SecondaryButton(
                    text = stringResource(R.string.common_cancel),
                    onClick = onCancel,
                    enabled = !busy,
                    modifier = Modifier.weight(1f),
                )
                SecondaryButton(
                    text = if (busy) stringResource(R.string.common_working) else confirmLabel,
                    onClick = onConfirm,
                    enabled = !busy && typedMatches,
                    destructive = destructive,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}
