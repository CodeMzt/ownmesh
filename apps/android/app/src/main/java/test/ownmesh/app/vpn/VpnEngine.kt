// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

/**
 * Boundary between VpnService and the sing-box `libbox` kernel (docs/design/09 §5.1-§5.2).
 *
 * The libbox AAR is NOT built or linked in this repository snapshot: [LibboxVpnEngine]
 * reports unavailable and [OwnMeshVpnService] fails honestly with `libbox_not_linked`.
 * Real integration plan:
 *  1. build libbox from pinned sing-box v1.14.3 source (gomobile, NDK r28, arm64 release /
 *     x86_64 debug), 16 KiB page aligned, recorded checksums + SBOM;
 *  2. implement PlatformInterface with VpnService.protect + physical interface tracking;
 *  3. pass the established TUN fd and the validated profile JSON to libbox start
 *     (CommandServer/PlatformInterface.startCommandServer or libbox.NewService), and only
 *     report CONNECTED after the kernel confirms the start;
 *  4. map libbox errors to stable codes and stop/reconnect according to 09 §5.5.
 */
interface VpnEngine {
    val engineId: String
    fun isAvailable(): Boolean
    fun version(): String?
    fun start(profileJson: String, tunFd: Int, protect: (Int) -> Boolean): VpnEngineStart
    fun stop()
}

sealed interface VpnEngineStart {
    data object Started : VpnEngineStart
    data class Failed(val code: String, val errorKey: String) : VpnEngineStart
}

/** Production engine boundary. libbox is deliberately not faked. */
object LibboxVpnEngine : VpnEngine {
    override val engineId: String = "libbox"
    private val bridgeAvailable: Boolean by lazy {
        // Present only when the libbox AAR (io.nekohasekai.libbox) plus our OwnMesh bridge
        // are on the classpath. Absent in this snapshot.
        try {
            Class.forName("io.nekohasekai.libbox.Libbox")
            Class.forName("test.ownmesh.app.vpn.OwnMeshLibboxBridge")
            true
        } catch (e: Throwable) {
            false
        }
    }

    override fun isAvailable(): Boolean = bridgeAvailable
    override fun version(): String? = null

    override fun start(profileJson: String, tunFd: Int, protect: (Int) -> Boolean): VpnEngineStart =
        VpnEngineStart.Failed("libbox_not_linked", "errors.vpnEngineUnavailable")

    override fun stop() = Unit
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
