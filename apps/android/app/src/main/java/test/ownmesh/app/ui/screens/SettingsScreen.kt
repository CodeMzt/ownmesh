// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import test.ownmesh.app.ui.components.Disclosure
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import test.ownmesh.app.BuildConfig
import test.ownmesh.app.R
import test.ownmesh.app.data.store.LanguageMode
import test.ownmesh.app.data.store.ThemeMode
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.components.KeyValueRow
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.OwnTextField
import test.ownmesh.app.ui.components.PillTone
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.SecondaryButton
import test.ownmesh.app.ui.components.Segment
import test.ownmesh.app.ui.components.Segmented
import test.ownmesh.app.ui.components.StatusPill
import test.ownmesh.app.ui.components.TextLink
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.relativeTimeText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import java.time.Instant

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    state: AppUiState,
    onBack: (() -> Unit)?,
    onRefreshSecurity: () -> Unit,
    onRevokeSession: (String?) -> Unit,
    onRevokeTrustedDevice: (String) -> Unit,
    onRegisterKey: () -> Unit,
    onTheme: (ThemeMode) -> Unit,
    onLanguage: (LanguageMode) -> Unit,
    onAutoReconnect: (Boolean) -> Unit,
    onApiBaseDraft: (String) -> Unit,
    onSaveApiBase: () -> Unit,
    onLogout: () -> Unit,
    onForgetLocal: () -> Unit,
    compact: Boolean = false,
) {
    val c = OwnMeshTheme.colors
    val now = Instant.now()
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (onBack != null) {
                TextLink(stringResource(R.string.common_back), onClick = onBack)
                Spacer(Modifier.width(4.dp))
            }
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.settings_title), style = if (compact) OwnMeshType.title2 else OwnMeshType.title1, color = c.inkPrimary)
            }
        }
        Spacer(Modifier.height(if (compact) 8.dp else 12.dp))

        if (state.restoreQuarantined) {
            Notice(stringResource(R.string.quarantine_body), NoticeTone.DANGER, modifier = Modifier.padding(bottom = 10.dp))
        }
        if (state.securityErrorKey != null) {
            Notice(keyText(state.securityErrorKey), NoticeTone.WARN, actionLabel = stringResource(R.string.common_retry), onAction = onRefreshSecurity, modifier = Modifier.padding(bottom = 10.dp))
        }

        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val wide = maxWidth >= 680.dp
            val inlineLabels = maxWidth >= 760.dp && LocalDensity.current.fontScale <= 1.15f
            val inset = if (compact) 8.dp else 12.dp
            FlowRow(
                maxItemsInEachRow = if (wide) 2 else 1,
                horizontalArrangement = Arrangement.spacedBy(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OwnMeshCard(Modifier.weight(1f), padding = inset) {
                    PreferenceChoice(stringResource(R.string.settings_themeTitle), inlineLabels) {
                        Segmented(
                            options = listOf(
                                Segment(ThemeMode.SYSTEM.name, stringResource(R.string.settings_themeSystem)),
                                Segment(ThemeMode.LIGHT.name, stringResource(R.string.settings_themeLight)),
                                Segment(ThemeMode.DARK.name, stringResource(R.string.settings_themeDark)),
                            ),
                            selectedKey = state.prefs.theme.name,
                            onSelect = { key -> onTheme(ThemeMode.valueOf(key)) },
                        )
                    }
                    Spacer(Modifier.height(if (compact) 10.dp else 14.dp))
                    PreferenceChoice(stringResource(R.string.settings_languageTitle), inlineLabels) {
                        Segmented(
                            options = listOf(
                                Segment(LanguageMode.SYSTEM.name, stringResource(R.string.settings_langSystem)),
                                Segment(LanguageMode.EN.name, stringResource(R.string.settings_langEn)),
                                Segment(LanguageMode.ZH_CN.name, stringResource(R.string.settings_langZh)),
                            ),
                            selectedKey = state.prefs.language.name,
                            onSelect = { key -> onLanguage(LanguageMode.valueOf(key)) },
                        )
                    }
                    Spacer(Modifier.height(if (compact) 10.dp else 14.dp))
                    Row(
                        Modifier.fillMaxWidth().toggleable(
                            value = state.prefs.autoReconnect, role = Role.Switch, onValueChange = onAutoReconnect,
                        ),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(stringResource(R.string.settings_autoReconnect), style = OwnMeshType.headline, color = c.inkPrimary)
                            Text(stringResource(R.string.settings_autoReconnectHint), style = OwnMeshType.caption, color = c.inkSecondary)
                        }
                        Spacer(Modifier.width(10.dp))
                        Switch(
                            checked = state.prefs.autoReconnect,
                            onCheckedChange = null,
                            colors = SwitchDefaults.colors(
                                checkedTrackColor = c.accent, checkedThumbColor = c.inkOnAccent,
                                uncheckedTrackColor = c.subtle, uncheckedThumbColor = c.inkSecondary,
                                uncheckedBorderColor = c.inkTertiary,
                            ),
                        )
                    }
                }
                Column(Modifier.weight(1f)) {
                    OwnMeshCard(padding = inset) {
                        Disclosure(stringResource(R.string.settings_signInAccess), OwnIcons.Access) {
                            TextLink(stringResource(R.string.common_refresh), onClick = onRefreshSecurity, enabled = !state.securityLoading)
                            // ---- Active sessions ----
                            OwnMeshCard(padding = 16.dp) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(OwnIcons.Lock, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text(stringResource(R.string.security_activeSessions), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.weight(1f))
                                    if (state.securityLoading) CircularProgressIndicator(Modifier.size(15.dp), color = c.accent, strokeWidth = 2.dp)
                                }
                                Spacer(Modifier.height(8.dp))
                                val sessions = state.sessions?.sessions
                                if (sessions == null) {
                                    Text(if (state.securityLoading) stringResource(R.string.overview_loading) else stringResource(R.string.security_sessionsEmpty), style = OwnMeshType.callout, color = c.inkSecondary)
                                } else if (sessions.isEmpty()) {
                                    Text(stringResource(R.string.security_sessionsEmpty), style = OwnMeshType.callout, color = c.inkSecondary)
                                } else {
                                    for (session in sessions) {
                                        Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Text(
                                                    session.device ?: session.deviceId ?: stringResource(R.string.security_sessionUnknownDevice),
                                                    style = OwnMeshType.headline,
                                                    color = c.inkPrimary,
                                                    modifier = Modifier.weight(1f),
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                                if (session.current) {
                                                    StatusPill(stringResource(R.string.security_sessionCurrent), PillTone.OK)
                                                    Spacer(Modifier.width(6.dp))
                                                }
                                                if (session.fresh) StatusPill(stringResource(R.string.security_sessionFresh), PillTone.INFO)
                                            }
                                            Spacer(Modifier.height(2.dp))
                                            Text(
                                                listOfNotNull(
                                                    session.kind,
                                                    session.address,
                                                    if (session.lastUsedAt != null) stringResource(R.string.security_lastUsed, relativeTimeText(session.lastUsedAt, now)) else null,
                                                ).joinToString(" · "),
                                                style = OwnMeshType.caption,
                                                color = c.inkSecondary,
                                            )
                                            Spacer(Modifier.height(6.dp))
                                            SecondaryButton(
                                                text = stringResource(R.string.security_revokeSession),
                                                onClick = { onRevokeSession(session.id) },
                                                destructive = true,
                                                enabled = !state.restoreQuarantined,
                                            )
                                        }
                                        Box(Modifier.fillMaxWidth().height(1.dp).background(c.borderSubtle))
                                    }
                                    Spacer(Modifier.height(8.dp))
                                }
                            }
                            Spacer(Modifier.height(12.dp))

                            // ---- Trusted devices ----
                            OwnMeshCard(padding = 16.dp) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(OwnIcons.Key, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text(stringResource(R.string.security_trustedDevices), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.weight(1f))
                                    state.trustedDevices?.let { trusted ->
                                        trusted.limit?.let { limit ->
                                            val count = trusted.keys.count { it.kind == "admin_login" }
                                            Text(stringResource(R.string.security_trustedLimit, count, limit), style = OwnMeshType.caption, color = c.inkTertiary)
                                        }
                                    }
                                }
                                Spacer(Modifier.height(8.dp))
                                val keys = state.trustedDevices?.keys
                                if (keys == null || keys.isEmpty()) {
                                    Text(stringResource(R.string.security_noTrustedDevices), style = OwnMeshType.callout, color = c.inkSecondary)
                                } else {
                                    for (key in keys) {
                                        Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                                            Column(Modifier.weight(1f)) {
                                                Text(key.label ?: key.device ?: key.id, style = OwnMeshType.headline, color = c.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                Text(
                                                    listOfNotNull(
                                                        when (key.kind) {
                                                            "admin_login" -> stringResource(R.string.security_loginKey)
                                                            "ssh_access" -> stringResource(R.string.security_accessKey)
                                                            else -> key.kind
                                                        },
                                                        key.device,
                                                        key.lastUsedAt?.let { stringResource(R.string.security_lastUsed, relativeTimeText(it, now)) },
                                                    ).joinToString(" · "),
                                                    style = OwnMeshType.caption,
                                                    color = c.inkSecondary,
                                                )
                                            }
                                            SecondaryButton(
                                                text = stringResource(R.string.security_revokeTrustedDevice),
                                                onClick = { onRevokeTrustedDevice(key.id) },
                                                destructive = true,
                                                enabled = !state.restoreQuarantined && state.deviceActionBusy == null,
                                            )
                                        }
                                    }
                                }
                                Spacer(Modifier.height(10.dp))
                                Box(Modifier.fillMaxWidth().height(1.dp).background(c.borderSubtle))
                                Spacer(Modifier.height(12.dp))
                                Text(stringResource(R.string.settings_deviceKeyTitle), style = OwnMeshType.headline, color = c.inkPrimary)
                                Spacer(Modifier.height(4.dp))
                                Text(stringResource(R.string.settings_deviceKeyBody), style = OwnMeshType.callout, color = c.inkSecondary)
                                Spacer(Modifier.height(10.dp))
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    PrimaryButton(
                                        text = stringResource(R.string.security_registerDeviceKey),
                                        onClick = onRegisterKey,
                                        enabled = state.record != null && !state.restoreQuarantined && state.deviceActionBusy == null,
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (state.pairedLogin == true && state.pairedAccess == true) {
                                        StatusPill(stringResource(R.string.settings_deviceKeyRegistered), PillTone.OK)
                                    }
                                }
                                Spacer(Modifier.height(6.dp))
                                Text(stringResource(R.string.settings_deviceKeyFreshNote), style = OwnMeshType.caption, color = c.inkTertiary)
                            }
                            Spacer(Modifier.height(12.dp))

                        }
                        Box(Modifier.fillMaxWidth().height(1.dp).background(c.borderSubtle))
                        Disclosure(stringResource(R.string.common_advanced), OwnIcons.Settings) {
                            // ---- API base override ----
                            OwnMeshCard(padding = 16.dp) {
                                Text(stringResource(R.string.settings_apiBaseTitle), style = OwnMeshType.title3, color = c.inkPrimary)
                                Spacer(Modifier.height(4.dp))
                                Text(stringResource(R.string.settings_apiBaseBody), style = OwnMeshType.callout, color = c.inkSecondary)
                                Spacer(Modifier.height(8.dp))
                                KeyValueRow(stringResource(R.string.settings_apiCurrent), state.apiBaseOverrideDraft.ifBlank { state.record?.let { it.origin.trimEnd('/') + "/api/v1" } ?: stringResource(R.string.onboarding_none) }, mono = true)
                                Spacer(Modifier.height(8.dp))
                                OwnTextField(
                                    value = state.apiBaseOverrideDraft,
                                    onValueChange = onApiBaseDraft,
                                    label = stringResource(R.string.settings_apiBaseLabel),
                                    placeholder = "https://admin.example.test/api/v1",
                                    helper = stringResource(R.string.settings_apiBaseHint),
                                    keyboardType = androidx.compose.ui.text.input.KeyboardType.Uri,
                                )
                                Spacer(Modifier.height(8.dp))
                                SecondaryButton(stringResource(R.string.settings_apiBaseSave), onClick = onSaveApiBase, modifier = Modifier.fillMaxWidth())
                            }
                            Spacer(Modifier.height(12.dp))

                            // ---- Instance info ----
                            OwnMeshCard(padding = 16.dp) {
                                Text(stringResource(R.string.settings_instanceTitle), style = OwnMeshType.title3, color = c.inkPrimary)
                                Spacer(Modifier.height(8.dp))
                                val info = state.instanceInfo
                                val rec = state.record
                                if (info == null && rec == null) {
                                    Text(stringResource(R.string.settings_instanceEmpty), style = OwnMeshType.callout, color = c.inkSecondary)
                                } else {
                                    KeyValueRow(stringResource(R.string.onboarding_instance), info?.instanceId ?: rec?.instanceId ?: "—", mono = true)
                                    KeyValueRow(stringResource(R.string.onboarding_adminOrigin), info?.origin ?: rec?.origin ?: "—", mono = true)
                                    KeyValueRow(stringResource(R.string.onboarding_portalOrigin), info?.portalOrigin ?: rec?.portalOrigin ?: "—", mono = true)
                                    KeyValueRow(stringResource(R.string.onboarding_internalOrigin), info?.internalOrigin ?: rec?.internalOrigin ?: "—", mono = true)
                                    KeyValueRow(stringResource(R.string.onboarding_headscaleUrl), info?.headscaleUrl ?: rec?.headscaleUrl ?: stringResource(R.string.onboarding_none), mono = true)
                                    info?.contractVersion?.let { KeyValueRow(stringResource(R.string.settings_contract), it, mono = true) }
                                    info?.minClientVersion?.let { KeyValueRow(stringResource(R.string.settings_minClient), it, mono = true) }
                                    if (state.instanceInfoErrorKey != null) {
                                        Spacer(Modifier.height(6.dp))
                                        Notice(keyText(state.instanceInfoErrorKey), NoticeTone.WARN)
                                    }
                                }
                            }
                            Spacer(Modifier.height(12.dp))

                            // ---- Sign out / local data ----
                            OwnMeshCard(padding = 16.dp) {
                                Text(stringResource(R.string.settings_dataTitle), style = OwnMeshType.title3, color = c.inkPrimary)
                                Spacer(Modifier.height(6.dp))
                                Text(stringResource(R.string.settings_dataBody), style = OwnMeshType.callout, color = c.inkSecondary)
                                Spacer(Modifier.height(12.dp))
                                SecondaryButton(stringResource(R.string.settings_forgetLocal), onClick = onForgetLocal, destructive = true, modifier = Modifier.fillMaxWidth())
                                Spacer(Modifier.height(6.dp))
                                Text(stringResource(R.string.settings_forgetLocalHint), style = OwnMeshType.caption, color = c.inkTertiary)
                            }
                        }
                        Box(Modifier.fillMaxWidth().height(1.dp).background(c.borderSubtle))
                        Disclosure(stringResource(R.string.settings_aboutTitle), OwnIcons.Info) {
                                KeyValueRow(stringResource(R.string.settings_version), "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) · ${BuildConfig.APPLICATION_ID}", mono = true)
                                KeyValueRow(stringResource(R.string.settings_license), "GPL-3.0-or-later", mono = true)
                                Spacer(Modifier.height(8.dp))
                                Notice(stringResource(R.string.settings_unsignedBody), NoticeTone.WARN, icon = OwnIcons.Warning)
                                Spacer(Modifier.height(8.dp))
                                Notice(stringResource(R.string.settings_apiBaseBodyShort), NoticeTone.INFO)
                        }
                    }
                    Spacer(Modifier.height(if (compact) 8.dp else 16.dp))
                    SecondaryButton(stringResource(R.string.settings_signOut), onClick = onLogout, leadingIcon = OwnIcons.Logout, modifier = Modifier.fillMaxWidth())
                }
            }
        }
    }
}

@Composable
private fun PreferenceChoice(label: String, inlineLabels: Boolean, content: @Composable () -> Unit) {
    val c = OwnMeshTheme.colors
    if (inlineLabels) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.width(84.dp))
            content()
        }
    } else {
        Text(label, style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
        content()
    }
}
