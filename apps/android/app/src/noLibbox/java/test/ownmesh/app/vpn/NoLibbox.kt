// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

@Suppress("UNUSED_PARAMETER")
internal fun createVpnEngine(context: android.content.Context): VpnEngine = UnavailableEngine

private object UnavailableEngine : VpnEngine {
    override val engineId = "libbox"
    override fun isAvailable() = false
    override fun version(): String? = null
    override fun accepts(profileJson: String) = false
    override fun start(profileJson: String, tunFd: Int, protect: (Int) -> Boolean) =
        VpnEngineStart.Failed(VpnSnapshot.REASON_LIBBOX_NOT_LINKED, "errors.vpnEngineUnavailable")
    override fun stop() = Unit
}
