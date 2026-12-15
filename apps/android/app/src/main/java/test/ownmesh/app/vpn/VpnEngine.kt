// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

/** All operations are serialized in :vpn. A successful native check precedes any system TUN. */
interface VpnEngine {
    val engineId: String
    fun isAvailable(): Boolean
    fun version(): String?
    fun accepts(profileJson: String): Boolean
    fun start(profileJson: String, tunFd: Int, protect: (Int) -> Boolean): VpnEngineStart
    fun stop()
}

sealed interface VpnEngineStart {
    data object Started : VpnEngineStart
    data class Failed(val code: String, val errorKey: String) : VpnEngineStart
}

/**
 * Test/preview-only engine that records lifecycle calls. It never opens a TUN or routes
 * packets and is never wired into OwnMeshVpnService in release builds.
 */
class FakeVpnEngine(private val failWith: VpnEngineStart.Failed? = null) : VpnEngine {
    override val engineId: String = "fake"
    var started = false
        private set
    var stopped = 0
        private set
    var lastProfile: String? = null
        private set
    var lastTunFd: Int = -2
        private set

    override fun isAvailable(): Boolean = true
    override fun version(): String = "fake-engine/0"

    override fun accepts(profileJson: String): Boolean = true
    override fun start(profileJson: String, tunFd: Int, protect: (Int) -> Boolean): VpnEngineStart {
        if (failWith != null) return failWith
        lastProfile = profileJson
        lastTunFd = tunFd
        started = true
        return VpnEngineStart.Started
    }

    override fun stop() {
        started = false
        stopped++
    }
}
