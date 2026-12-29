// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.util.concurrent.Executors
import test.ownmesh.app.R
import test.ownmesh.app.domain.ProfilePhase
import test.ownmesh.app.domain.ValidatedProfile

private const val PROBE = "test.ownmesh.app.tunprobe"
private const val RUN = "test.ownmesh.app.tunprobe.RUN"
// The system and mixed stacks require an adjacent address and a TCP listener.
// The in-process gVisor stack accepts a host /32 without creating IP sockets.
private const val CONFIG = """{"log":{"disabled":true},"inbounds":[{"type":"tun","tag":"tun","stack":"gvisor","address":["169.254.20.1/32"],"mtu":1280,"auto_route":false}]}"""
internal const val RESUME = "test.ownmesh.app.tunprobe.REUSE_EXISTING_GRANT"
internal const val MESH_PROBE = "test.ownmesh.app.tunprobe.MESH"
private const val MESH_CONFIG = """{"log":{"disabled":true},"inbounds":[{"type":"tun","tag":"tun","stack":"gvisor","address":["100.64.42.2/32"],"mtu":1280,"auto_route":false,"route_address":["100.64.42.0/24"],"dns_address":["100.64.42.1"]}]}"""

internal fun Context.assertOfflineProbe() {
    check(packageName == PROBE && Build.HARDWARE in setOf("ranchu", "goldfish"))
    check(checkSelfPermission(android.Manifest.permission.INTERNET) == PackageManager.PERMISSION_DENIED)
    check(requireNotNull(getSystemService(ConnectivityManager::class.java)).activeNetwork == null)
}

private fun Context.event(code: String) {
    File(filesDir, "probe-events").appendText(code + "\n")
}

/** No launcher or deep link. Only the disposable-emulator instrumentation starts this Activity. */
class OfflineTunActivity : Activity() {
    private fun startProbe() {
        startForegroundService(Intent(this, OfflineTunService::class.java).setAction(RUN)
            .putExtra(MESH_PROBE, intent.getBooleanExtra(MESH_PROBE, false)))
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (state != null) return
        assertOfflineProbe()
        if (intent.action == RESUME) {
            check(VpnService.prepare(this) == null)
            event("existing_grant")
            startProbe()
            finish()
            return
        }
        val intent = requireNotNull(VpnService.prepare(this))
        event("awaiting_consent")
        startActivityForResult(intent, 1)
    }

    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        if (request == 1 && result == RESULT_OK && VpnService.prepare(this) == null) {
            assertOfflineProbe()
            event("consent_granted")
            startProbe()
        } else {
            event("consent_declined")
        }
        finish()
    }
}

/** No peers, proxies, default routes, socket permission or command listener. */
class OfflineTunService : VpnService() {
    private val worker = Executors.newSingleThreadExecutor()
    private val engine by lazy { createVpnEngine(this) }
    private var descriptor: ParcelFileDescriptor? = null
    private var baseline = 0
    private var started = false

    override fun onStartCommand(intent: Intent?, flags: Int, id: Int): Int {
        if (intent?.action != RUN || started) return START_NOT_STICKY
        started = true
        val channel = "offline"
        getSystemService(NotificationManager::class.java)!!.createNotificationChannel(
            NotificationChannel(channel, "Offline probe", NotificationManager.IMPORTANCE_LOW),
        )
        startForeground(41, Notification.Builder(this, channel)
            .setSmallIcon(R.drawable.ic_stat_ownmesh).setContentTitle("OwnMesh Offline Probe").build())
        worker.execute {
            try {
                assertOfflineProbe()
                val mesh = intent.getBooleanExtra(MESH_PROBE, false)
                val config = if (mesh) MESH_CONFIG else CONFIG
                check(prepare(this) == null && engine.accepts(config))
                event("config_checked")
                baseline = tunCount()
                val builder = Builder().setSession("OwnMesh Offline Probe")
                if (mesh) {
                    // Fixed offline data only. The probe accepts no credentials, JSON or route input.
                    val profile = ValidatedProfile(ProfilePhase.FINAL, false, true, listOf("100.64.42.2/32"),
                        emptyList(), listOf("100.64.42.1"), 1280, null)
                    builder.applyTun(profile, KernelProfile(config, listOf("100.64.42.0/24"), false))
                } else builder.setMtu(1280).setBlocking(false).addAddress("169.254.20.1", 32)
                val pfd = requireNotNull(builder.establish())
                descriptor = pfd
                event("tun_established")
                val flagsNow = Os.fcntlInt(pfd.fileDescriptor, OsConstants.F_GETFL, 0)
                check(flagsNow and OsConstants.O_NONBLOCK != 0 && tunCount() == baseline + 1)
                event("nonblocking_verified")
                val result = engine.start(config, pfd.fd) { false }
                if (result is VpnEngineStart.Failed) event(result.code)
                check(result == VpnEngineStart.Started)
                event("native_started")
                check(tunCount() > baseline + 1)
                event("libbox_started")
            } catch (_: Exception) {
                release()
                event("probe_failed")
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        event("revoked")
        worker.execute { release() }
        super.onRevoke()
    }

    override fun onDestroy() {
        worker.execute {
            release()
            event("destroyed")
        }
        worker.shutdown()
        super.onDestroy()
    }

    private fun release() {
        val fd = descriptor ?: return
        descriptor = null
        engine.stop()
        val raw = fd.fileDescriptor
        fd.close()
        event(if (!raw.valid() && tunCount() == baseline) "descriptors_released" else "fd_leak")
    }

    private fun tunCount() = requireNotNull(File("/proc/self/fd").listFiles()).count {
        runCatching { Os.readlink(it.path) }.getOrNull() in setOf("/dev/tun", "/dev/net/tun")
    }
}
