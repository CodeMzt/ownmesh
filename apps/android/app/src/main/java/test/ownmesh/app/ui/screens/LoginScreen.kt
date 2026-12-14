// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import test.ownmesh.app.R
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.components.BrandMark
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.OwnTextField
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.SecondaryButton
import test.ownmesh.app.ui.components.TextLink
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType

@Composable
fun LoginScreen(
    state: AppUiState,
    onLogin: (password: String, code: String) -> Unit,
    onDeviceKeyLogin: () -> Unit,
    onApiBaseDraft: (String) -> Unit,
    onSaveApiBase: () -> Unit,
    onOpenOnboarding: () -> Unit,
    onDismissNotice: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var countdown by remember { mutableIntStateOf(state.login.retryAfterSeconds ?: 0) }
    var showServer by remember { mutableStateOf(state.record == null) }
    val busy = state.login.busy

    LaunchedEffect(state.login.failureNonce) {
        if (state.login.failureNonce > 0) {
            password = ""
        }
    }
    LaunchedEffect(state.login.retryAfterSeconds) {
        countdown = state.login.retryAfterSeconds ?: 0
        while (countdown > 0) {
            delay(1000)
            countdown -= 1
        }
    }
    // "Server token cleared" notice is dismissed when the user starts interacting with login.

    Box(Modifier.fillMaxSize().background(c.canvas), contentAlignment = Alignment.TopCenter) {
        Column(
            Modifier
                .widthIn(max = 520.dp)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(Modifier.height(12.dp))
            Box(
                Modifier.size(84.dp).clip(CircleShape).background(c.card),
                contentAlignment = Alignment.Center,
            ) {
                BrandMark(size = 52.dp)
            }
            Spacer(Modifier.height(14.dp))
            Text("OwnMesh", style = OwnMeshType.title1, color = c.inkPrimary)
            Spacer(Modifier.height(4.dp))
            Text(
                stringResource(R.string.login_subtitle, state.record?.deviceName?.let { "$it · ${state.record.origin}" } ?: stringResource(R.string.login_noInstance)),
                style = OwnMeshType.callout,
                color = c.inkSecondary,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(18.dp))

            if (state.sessionNoticeKey != null) {
                Notice(
                    text = keyText(state.sessionNoticeKey),
                    tone = NoticeTone.WARN,
                    actionLabel = stringResource(R.string.common_close),
                    onAction = onDismissNotice,
                )
                Spacer(Modifier.height(12.dp))
            }

            OwnMeshCard(padding = 18.dp) {
                Text(stringResource(R.string.login_title), style = OwnMeshType.title2, color = c.inkPrimary)
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.login_body), style = OwnMeshType.callout, color = c.inkSecondary)
                if (state.login.errorKey != null) {
                    Spacer(Modifier.height(12.dp))
                    Notice(keyText(state.login.errorKey), NoticeTone.DANGER)
                }
                if (countdown > 0) {
                    Spacer(Modifier.height(8.dp))
                    Text(stringResource(R.string.login_retryIn, countdown), style = OwnMeshType.caption, color = c.statusWarn)
                }
                Spacer(Modifier.height(14.dp))
                OwnTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = stringResource(R.string.auth_passwordLabel),
                    placeholder = stringResource(R.string.auth_passwordPlaceholder),
                    isPassword = true,
                    enabled = !busy,
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Next,
                )
                Spacer(Modifier.height(12.dp))
                OwnTextField(
                    value = code,
                    onValueChange = { code = it.filter { ch -> ch.isDigit() }.take(8) },
                    label = stringResource(R.string.auth_codeLabel),
                    placeholder = stringResource(R.string.auth_codePlaceholder),
                    helper = stringResource(R.string.login_codeHelper),
                    enabled = !busy,
                    keyboardType = KeyboardType.NumberPassword,
                    imeAction = ImeAction.Done,
                )
                Spacer(Modifier.height(16.dp))
                PrimaryButton(
                    text = if (busy) stringResource(R.string.auth_signingIn) else stringResource(R.string.auth_signIn),
                    onClick = { if (password.isNotEmpty()) onLogin(password, code) },
                    enabled = password.isNotEmpty() && !busy && countdown <= 0,
                    loading = busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (state.record != null) {
                    Spacer(Modifier.height(12.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.weight(1f).height(1.dp).background(c.borderSubtle))
                        Text(stringResource(R.string.auth_or), style = OwnMeshType.caption, color = c.inkTertiary, modifier = Modifier.padding(horizontal = 10.dp))
                        Box(Modifier.weight(1f).height(1.dp).background(c.borderSubtle))
                    }
                    Spacer(Modifier.height(12.dp))
                    SecondaryButton(
                        text = stringResource(R.string.auth_deviceKeySignIn),
                        onClick = onDeviceKeyLogin,
                        enabled = !busy,
                        leadingIcon = OwnIcons.Key,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.login_deviceKeyNote),
                        style = OwnMeshType.caption,
                        color = c.inkTertiary,
                    )
                }
            }
            Spacer(Modifier.height(14.dp))

            OwnMeshCard(padding = 16.dp) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(OwnIcons.Settings, contentDescription = null, tint = c.inkTertiary, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(stringResource(R.string.login_serverTitle), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.weight(1f))
                    TextLink(
                        text = if (showServer) stringResource(R.string.common_hide) else stringResource(R.string.common_show),
                        onClick = { showServer = !showServer },
                    )
                }
                if (showServer) {
                    Spacer(Modifier.height(8.dp))
                    OwnTextField(
                        value = state.apiBaseOverrideDraft,
                        onValueChange = onApiBaseDraft,
                        label = stringResource(R.string.login_serverLabel),
                        placeholder = "https://admin.example.test",
                        helper = stringResource(R.string.login_serverHelper),
                        keyboardType = KeyboardType.Uri,
                        imeAction = ImeAction.Done,
                    )
                    Spacer(Modifier.height(8.dp))
                    SecondaryButton(stringResource(R.string.login_serverSave), onClick = onSaveApiBase, modifier = Modifier.fillMaxWidth())
                }
            }
            Spacer(Modifier.height(14.dp))
            TextLink(stringResource(R.string.login_importBundle), onClick = onOpenOnboarding)
            Spacer(Modifier.height(20.dp))
        }
    }
}
