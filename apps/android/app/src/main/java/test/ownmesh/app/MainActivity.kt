// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import test.ownmesh.app.data.store.ThemeMode
import test.ownmesh.app.ui.LocalizedApp
import test.ownmesh.app.ui.OwnMeshApp
import test.ownmesh.app.ui.OwnMeshViewModel
import test.ownmesh.app.ui.theme.OwnMeshTheme

/**
 * Single activity hosting Compose. Deep links (ownmesh://join/v1?s=&b=&f=) are parsed locally
 * and shown for explicit "Fetch bundle" confirmation; they never auto-fetch or replace trust.
 */
class MainActivity : ComponentActivity() {
    private val vm: OwnMeshViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) vm.handleDeepLink(intent?.dataString)
        setContent {
            val state by vm.state.collectAsStateWithLifecycle()
            val systemDark = isSystemInDarkTheme()
            val dark = when (state.prefs.theme) {
                ThemeMode.SYSTEM -> systemDark
                ThemeMode.LIGHT -> false
                ThemeMode.DARK -> true
            }
            OwnMeshTheme(darkTheme = dark) {
                LocalizedApp(state.prefs.language) {
                    val lifecycleOwner = LocalLifecycleOwner.current
                    DisposableEffect(lifecycleOwner) {
                        val observer = LifecycleEventObserver { _, event ->
                            when (event) {
                                Lifecycle.Event.ON_START -> vm.onAppForeground()
                                Lifecycle.Event.ON_STOP -> vm.onAppBackground()
                                else -> Unit
                            }
                        }
                        lifecycleOwner.lifecycle.addObserver(observer)
                        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
                    }
                    OwnMeshApp(vm)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        vm.handleDeepLink(intent.dataString)
    }
}
