// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.Os
import androidx.test.platform.app.InstrumentationRegistry
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import test.ownmesh.app.domain.DeviceKind
import test.ownmesh.app.domain.DnsRule
import test.ownmesh.app.domain.MobileBinding
import test.ownmesh.app.domain.ProfileContext
import test.ownmesh.app.domain.ProfilePhase
import test.ownmesh.app.domain.ProfileValidation
import test.ownmesh.app.domain.ProfileValidator

/** Run in a dedicated instrumentation invocation without loading the remote-go library. */
class LibboxLifecycleTest {
    @Test
    fun checkBothModesWithoutOpeningTun() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("ownmeshDisposable") == "true" && args.getString("ownmeshMobileFixtures") == "true")
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        val inst = InstrumentationRegistry.getInstrumentation()
        val ctx = inst.targetContext
        assertNotNull(VpnService.prepare(ctx))
        val engine = createVpnEngine(ctx)
        val root = inst.context.assets.open("mobile.json").bufferedReader().use { Json.parseToJsonElement(it.readText()).jsonObject }
        for (data in listOf(root, root.getValue("ipv4").jsonObject)) {
            // AndroidBoundaryTest checks the signed enrollment separately, in the remote-go process.
            val bundle = data.getValue("bundle").jsonObject
            fun field(key: String) = bundle.getValue(key).jsonPrimitive.content
            val id = bundle.getValue("device").jsonObject.getValue("id").jsonPrimitive.content
            val names = bundle.getValue("dns_rules").jsonArray.map {
                DnsRule(it.jsonObject.getValue("name").jsonPrimitive.content, it.jsonObject.getValue("address").jsonPrimitive.content)
            }
            val binding = ProfileContext(DeviceKind.CLIENT, ProfilePhase.FINAL, field("headscale_url"),
                field("origin"), field("portal_origin"), field("internal_origin"), binding = MobileBinding(id, names, null))
            for (name in listOf("overlay", "hy2", "socks")) {
                val raw = data.getValue("profiles").jsonObject.getValue(name).toString()
                val valid = (ProfileValidator.validate(raw, binding) as ProfileValidation.Valid).profile
                fun checkMode(exit: Boolean, physicalDns: Boolean) {
                    val config = kernelProfile(raw, field("instance_id"), id, ctx.cacheDir, valid, exit, physicalDns)
                    assertTrue("$name exit=$exit physicalDns=$physicalDns", engine.accepts(config.json))
                }
                checkMode(exit = false, physicalDns = true)
                checkMode(exit = false, physicalDns = false)
                if (valid.egressAvailable) checkMode(exit = true, physicalDns = false)
            }
        }
        assertNotNull(VpnService.prepare(ctx))
    }

    @Test
    fun localCommandLifecycleAndInvalidTunRollback() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("ownmeshDisposable") == "true")
        assumeTrue(args.getString("class") == javaClass.name)
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        assertNotNull(VpnService.prepare(ctx))
        val engine = createVpnEngine(ctx)
        assertEquals("1.14.3", engine.version())
        assertFalse(engine.accepts("{}"))
        assertFalse(engine.accepts("""{"unknown_field":1}"""))

        val pipe = ParcelFileDescriptor.createPipe()
        try {
            val fd = pipe[0].fd
            val config = """{"log":{"disabled":true},"inbounds":[{"type":"tun","tag":"tun","stack":"gvisor","mtu":1280,"address":["169.254.20.1/32"],"auto_route":false}]}"""
            assertTrue(engine.accepts(config))
            val bridge = AndroidPlatform(ctx, fd) { false }
            val server = Libbox.newCommandServer(NoCommands, bridge)
            try {
                // No listener, endpoint, peer, proxy or destination. Do not call server.start().
                server.startOrReloadService("""{"log":{"disabled":true}}""", OverrideOptions())
                assertFalse(bridge.tunOpened)
                server.closeService()
            } finally {
                server.close()
                bridge.close()
            }

            // Exercise libbox's actual openTun callback. A pipe is never a valid TUN.
            val invalid = AndroidPlatform(ctx, fd) { false }
            val second = Libbox.newCommandServer(NoCommands, invalid)
            try {
                assertThrows(Exception::class.java) {
                    second.startOrReloadService(config, OverrideOptions())
                }
                assertTrue(invalid.tunOpened)
            } finally {
                runCatching { second.closeService() }
                second.close()
                invalid.close()
            }
            repeat(2) {
                val result = engine.start(config, fd) { false }
                assertTrue(result is VpnEngineStart.Failed)
                engine.stop()
                assertNotNull(Os.fstat(pipe[0].fileDescriptor))
            }
            assertNotNull(VpnService.prepare(ctx))
        } finally {
            engine.stop()
            pipe.forEach { it.close() }
        }
    }
}
