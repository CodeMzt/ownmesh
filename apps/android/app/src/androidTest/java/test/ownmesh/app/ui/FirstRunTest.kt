// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Application
import android.graphics.Bitmap
import android.net.VpnService
import android.os.Build
import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.platform.app.InstrumentationRegistry
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.cancel
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import test.ownmesh.app.AppContainerBindings
import test.ownmesh.app.AppContainer
import test.ownmesh.app.BuildConfig
import test.ownmesh.app.RemoteOnlyContainer
import test.ownmesh.app.data.api.OwnMeshApiClient
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.data.store.LanguageMode
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.ProfileRepository
import test.ownmesh.app.data.store.StoredProfileSlot
import test.ownmesh.app.domain.OnboardingError
import test.ownmesh.app.nativebridge.FakeRemoteEngine
import test.ownmesh.app.ui.theme.OwnMeshTheme
import java.time.Instant
import java.io.File

/** No portal, account or real profile. The consent test only dismisses system dialogs on a disposable emulator. */
class FirstRunTest {
    @get:Rule val compose = createComposeRule()
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val app = inst.targetContext.applicationContext as Application
    private val container = object : AppContainerBindings by RemoteOnlyContainer(FakeRemoteEngine()) {
        override var record: OnboardingRecord? = null
        var revoked = false
        override fun profileMailboxRevoked(record: OnboardingRecord) = revoked
        override val profileRepository = object : ProfileRepository {
            override fun load(): OnboardingRecord? = null
            override fun save(record: OnboardingRecord) = throw StorageUnavailableException("unavailable")
            override fun clear() = Unit
        }
    }
    private val vm = OwnMeshViewModel(app, container, false, { error("no remote") }, false,
        clock = { Instant.parse("2026-01-01T00:01:00Z") })

    private fun show() = compose.setContent {
        OwnMeshTheme { LocalizedApp(LanguageMode.ZH_CN) { OwnMeshApp(vm) } }
    }

    @Test fun manualSetupShowsSaveErrorsOnConfirmation() {
        assumeTrue(BuildConfig.BUNDLED_REMOTE)
        val raw = inst.context.assets.open("bootstrap.json").bufferedReader().use { it.readText() }
        val vector = Json.parseToJsonElement(raw).jsonObject.getValue("vectors").jsonArray.first().jsonObject
        show()
        compose.onNodeWithText("开始设置").performScrollTo().performClick()
        compose.onNodeWithText("手动导入配置包").performScrollTo().performClick()
        compose.onAllNodes(hasSetTextAction())[1].performTextReplacement(vector.getValue("canonical_signed_bundle").jsonPrimitive.content)
        compose.onNodeWithText("校验配置包").performScrollTo().performClick()
        compose.onNodeWithText("保存并激活").performScrollTo().performClick()
        compose.onNodeWithText("受保护存储已锁定", substring = true).assertIsDisplayed()
        container.revoked = true
        compose.onNodeWithText("保存并激活").performScrollTo().performClick()
        compose.onNodeWithText("此配置包已失效", substring = true).assertIsDisplayed()
    }

    @Test fun notificationDenialStillRequestsVpnConsent() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("ownmeshDisposable") == "true")
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish") && Build.VERSION.SDK_INT >= 33)
        assumeTrue(VpnService.prepare(app) != null)
        val savedRecord = OnboardingRecord(
            purpose = "enroll", deviceId = "demo", deviceName = "Phone", deviceKind = "client",
            instanceId = "example", origin = "", portalOrigin = "", internalOrigin = "", subscriptionUrl = "",
            token = "", authorityKeys = emptyList(), fingerprint = "", issuedAt = "", expires = "",
            revision = 1, bundleConsumed = true,
            candidate = StoredProfileSlot("join", 1, egressAvailable = false, overlayOnly = true, tunAddresses = emptyList(),
                routes = emptyList(), dnsServers = emptyList(), mtu = 1280, stateDirectory = null, rawJson = "{}", storedAtMs = 0),
        )
        val cold = object : AppContainerBindings by AppContainer(app) {
            override var record: OnboardingRecord? = null
            override val api = OwnMeshApiClient({ null })
            override fun profileMailboxRevoked(record: OnboardingRecord) = false
            override val profileRepository = object : ProfileRepository {
                override fun load() = savedRecord
                override fun save(record: OnboardingRecord) = error("Unexpected profile write")
                override fun clear() = error("Unexpected profile clear")
            }
        }
        val resumed = OwnMeshViewModel(app, cold, true, { error("no remote") }, false)
        compose.setContent {
            OwnMeshTheme { LocalizedApp(LanguageMode.ZH_CN) { OwnMeshApp(resumed) } }
        }
        val automation = inst.uiAutomation
        val original = automation.serviceInfo
        automation.serviceInfo = automation.serviceInfo.apply {
            flags = flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        }
        fun capture(name: String) {
            if (InstrumentationRegistry.getArguments().getString("ownmeshCapture") != "true") return
            val bitmap = automation.takeScreenshot() ?: return
            val dir = File(app.getExternalFilesDir(null), "captures/recovery").apply { mkdirs() }
            File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
            bitmap.recycle()
        }
        fun denyVpn(attempt: Int) {
            var button: AccessibilityNodeInfo? = null
            compose.waitUntil(10_000) {
                val root = automation.rootInActiveWindow
                when (root?.packageName) {
                    "com.android.permissioncontroller" ->
                        root.findAccessibilityNodeInfosByViewId("com.android.permissioncontroller:id/permission_deny_button")
                            .firstOrNull()?.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                    "com.android.vpndialogs" ->
                        button = root.findAccessibilityNodeInfosByViewId("android:id/button2").firstOrNull()
                }
                button != null
            }
            capture("vpn-$attempt")
            assertTrue(button!!.performAction(AccessibilityNodeInfo.ACTION_CLICK))
            compose.waitUntil(5_000) { resumed.state.value.vpnConsentPrompt == null }
            assertEquals(OnboardingError.CONSENT_DENIED, resumed.state.value.onboarding.error)
        }
        try {
            compose.onNodeWithText("连接组网").assertIsDisplayed()
            capture("signed-out")
            compose.onNodeWithText("连接组网").performClick()
            denyVpn(1)
            compose.onNodeWithText("重试").performScrollTo().assertIsDisplayed()
            capture("retry")
            compose.onNodeWithText("重试").performClick()
            denyVpn(2)
            assertEquals(savedRecord, cold.record)
        } finally {
            automation.serviceInfo = original
            resumed.viewModelScope.cancel()
        }
    }
}
