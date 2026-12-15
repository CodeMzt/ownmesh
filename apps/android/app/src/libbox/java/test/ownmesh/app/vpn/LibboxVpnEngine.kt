// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import android.content.Context
import go.Seq
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.SystemProxyStatus
import java.io.File

internal fun createVpnEngine(context: Context): VpnEngine = LibboxVpnEngine(context)

/** Gomobile owns process-wide setup and signal handlers. This code runs exclusively in :vpn. */
private object Runtime {
    private var loaded: String? = null

    @Synchronized
    fun load(context: Context): String? {
        loaded?.let { return it }
        return try {
            Seq.setContext(context.applicationContext)
            val version = Libbox.version()
            check(version == "1.14.3")
            Libbox.setup(SetupOptions().apply {
                basePath = context.noBackupFilesDir.path
                workingPath = File(context.noBackupFilesDir, "libbox").path
                tempPath = File(context.cacheDir, "libbox").path
                crashReportSource = "vpn"
                fixAndroidStack = true
                debug = false
            })
            loaded = version
            version
        } catch (_: LinkageError) {
            null
        } catch (_: Exception) {
            null
        }
    }
}

private class LibboxVpnEngine(private val context: Context) : VpnEngine {
    override val engineId = "libbox"
    private var server: CommandServer? = null
    private var platform: AndroidPlatform? = null
    private val loadedVersion by lazy { Runtime.load(context) }

    override fun version() = loadedVersion
    override fun isAvailable() = version() != null

    override fun accepts(profileJson: String): Boolean {
        if (!isAvailable()) return false
        return try {
            Libbox.checkConfig(profileJson)
            Libbox.hasTunInbound(profileJson)
        } catch (_: Exception) {
            // Upstream config errors can contain credential-bearing fragments.
            false
        }
    }

    override fun start(profileJson: String, tunFd: Int, protect: (Int) -> Boolean): VpnEngineStart {
        val failed = VpnEngineStart.Failed("libbox_start_failed", "errors.vpnEngineUnavailable")
        if (tunFd < 0 || !isAvailable() || server != null) return failed
        return try {
            val bridge = AndroidPlatform(context, tunFd, protect)
            platform = bridge
            val instance = Libbox.newCommandServer(NoCommands, bridge)
            server = instance
            // start() exposes a gRPC listener. Only start the in-process service.
            instance.startOrReloadService(profileJson, OverrideOptions())
            check(bridge.tunOpened)
            VpnEngineStart.Started
        } catch (e: Exception) {
            // Only stable classifications cross the process boundary. Never relay
            // native messages, which can include part of the submitted profile.
            val reason = when {
                e.message?.contains("permission denied", ignoreCase = true) == true -> "libbox_permission_denied"
                e.message?.contains("operation not permitted", ignoreCase = true) == true -> "libbox_permission_denied"
                e.message?.contains("network is unreachable", ignoreCase = true) == true -> "libbox_network_unreachable"
                e.message?.contains("unsupported platform operation") == true -> "libbox_platform_unsupported"
                platform?.tunOpened == true -> "libbox_tun_start_failed"
                else -> failed.code
            }
            stop()
            failed.copy(code = reason)
        } catch (_: LinkageError) {
            stop()
            failed
        }
    }

    override fun stop() {
        val previous = server
        server = null
        runCatching { previous?.closeService() }
        runCatching { previous?.close() }
        platform?.close()
        platform = null
    }
}

internal object NoCommands : CommandServerHandler {
    override fun getSystemProxyStatus() = SystemProxyStatus()
    override fun writeDebugMessage(message: String?) = Unit
    override fun serviceStop(): Unit = unsupported()
    override fun serviceReload(): Unit = unsupported()
    override fun setSystemProxyEnabled(enabled: Boolean): Unit = unsupported()
    override fun triggerNativeCrash(): Unit = unsupported()
    override fun connectSSHAgent(): Int = unsupported()
}

internal fun unsupported(): Nothing = throw UnsupportedOperationException("unsupported platform operation")
