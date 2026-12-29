// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.store

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

enum class ThemeMode { SYSTEM, LIGHT, DARK }
enum class LanguageMode(val tag: String?) { SYSTEM(null), EN("en"), ZH_CN("zh-CN") }

data class UserPreferences(
    val theme: ThemeMode = ThemeMode.SYSTEM,
    val language: LanguageMode = LanguageMode.SYSTEM,
    val autoReconnect: Boolean = false,
    /** Development-only API base override (same-origin / overlay URL); never a secret. */
    val apiBaseOverride: String? = null,
    val trustedDeviceEnabled: Boolean = false,
    /** Most recently opened computers first (target ids only, no names or addresses). */
    val recentTargetIds: List<String> = emptyList(),
    /** First-use mobile remote gesture hint dismissed by the user (can still be viewed in More). */
    val remoteGestureHintDismissed: Boolean = false,
)

private val Context.ownMeshDataStore by preferencesDataStore(name = "ownmesh_prefs")

class AppPreferences(private val context: Context) {
    private val keyTheme = stringPreferencesKey("theme")
    private val keyLanguage = stringPreferencesKey("language")
    private val keyAutoReconnect = booleanPreferencesKey("auto_reconnect")
    private val keyApiBase = stringPreferencesKey("api_base_override")
    private val keyTrustedDevice = booleanPreferencesKey("trusted_device_enabled")
    private val keyRecentTargets = stringPreferencesKey("recent_targets")
    private val keyGestureHintDismissed = booleanPreferencesKey("remote_gesture_hint_dismissed")

    val flow: Flow<UserPreferences> = context.applicationContext.ownMeshDataStore.data.map { prefs ->
        UserPreferences(
            theme = prefs[keyTheme]?.let { runCatching { ThemeMode.valueOf(it) }.getOrNull() } ?: ThemeMode.SYSTEM,
            language = prefs[keyLanguage]?.let { tag -> LanguageMode.entries.firstOrNull { it.tag == tag } } ?: LanguageMode.SYSTEM,
            autoReconnect = prefs[keyAutoReconnect] ?: false,
            apiBaseOverride = prefs[keyApiBase]?.takeIf { it.isNotBlank() },
            trustedDeviceEnabled = prefs[keyTrustedDevice] ?: false,
            recentTargetIds = prefs[keyRecentTargets]?.split(',')?.filter { it.isNotBlank() }.orEmpty(),
            remoteGestureHintDismissed = prefs[keyGestureHintDismissed] ?: false,
        )
    }

    suspend fun setTheme(mode: ThemeMode) { context.applicationContext.ownMeshDataStore.edit { it[keyTheme] = mode.name } }
    suspend fun setLanguage(mode: LanguageMode) {
        context.applicationContext.ownMeshDataStore.edit { prefs ->
            val tag = mode.tag
            if (tag == null) prefs.remove(keyLanguage) else prefs[keyLanguage] = tag
        }
    }
    suspend fun setAutoReconnect(enabled: Boolean) { context.applicationContext.ownMeshDataStore.edit { it[keyAutoReconnect] = enabled } }
    suspend fun setApiBaseOverride(value: String?) {
        context.applicationContext.ownMeshDataStore.edit { prefs ->
            if (value.isNullOrBlank()) prefs.remove(keyApiBase) else prefs[keyApiBase] = value.trim()
        }
    }
    suspend fun markRecentTarget(targetId: String) {
        if (targetId.isBlank() || ',' in targetId) return
        context.applicationContext.ownMeshDataStore.edit { prefs ->
            val current = prefs[keyRecentTargets]?.split(',')?.filter { it.isNotBlank() }.orEmpty()
            prefs[keyRecentTargets] = recentOrder(current, targetId).joinToString(",")
        }
    }
    suspend fun clearRecentTargets() { context.applicationContext.ownMeshDataStore.edit { it.remove(keyRecentTargets) } }
    suspend fun setTrustedDeviceEnabled(enabled: Boolean) { context.applicationContext.ownMeshDataStore.edit { it[keyTrustedDevice] = enabled } }
    suspend fun setRemoteGestureHintDismissed(dismissed: Boolean) {
        context.applicationContext.ownMeshDataStore.edit { it[keyGestureHintDismissed] = dismissed }
    }
}

internal const val MAX_RECENT_TARGETS = 8

internal fun recentOrder(current: List<String>, opened: String): List<String> =
    (listOf(opened) + current.filter { it != opened }).take(MAX_RECENT_TARGETS)
