// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt-in only. A person must approve the Android system prompt, then disconnect in Settings. */
class OfflineTunTest {
    @Test
    fun establishThenRevoke() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("class") == javaClass.name && args.getString("ownmeshConsentProbe") == "true")
        val inst = InstrumentationRegistry.getInstrumentation()
        val ctx = inst.targetContext
        ctx.assertOfflineProbe()
        val events = File(ctx.filesDir, "probe-events")
        val intent = Intent(ctx, OfflineTunActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val initial = if (args.getString("ownmeshResumeConsent") == "true") {
            // A diagnostic rerun may use an existing grant. It never opens a consent prompt.
            assertNull(VpnService.prepare(ctx))
            val previous = events.readLines()
            check("consent_granted" in previous || "existing_grant" in previous)
            check("revoked" !in previous && "descriptors_released" in previous)
            check(events.renameTo(File(ctx.filesDir, "prior-probe-" + SystemClock.elapsedRealtime())))
            intent.action = RESUME
            listOf("existing_grant")
        } else {
            check(!events.exists())
            assertNotNull(VpnService.prepare(ctx))
            listOf("awaiting_consent", "consent_granted")
        }
        inst.startActivitySync(intent)
        val expected = initial + listOf("config_checked", "tun_established",
            "nonblocking_verified", "native_started", "libbox_started", "revoked", "descriptors_released", "destroyed")
        val deadline = SystemClock.elapsedRealtime() + 240_000L
        while (SystemClock.elapsedRealtime() < deadline) {
            val lines = if (events.exists()) events.readLines() else emptyList()
            if (lines == expected) {
                assertNotNull(VpnService.prepare(ctx))
                return
            }
            assertFalse("probe_failed" in lines || "consent_declined" in lines || "fd_leak" in lines)
            SystemClock.sleep(250)
        }
        fail("Probe timed out")
    }
}
