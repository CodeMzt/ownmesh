// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.api

import java.net.InetAddress
import java.net.Socket
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import test.ownmesh.app.domain.TransportError

class PortalNetworkTest {
    private val origin = "https://portal.example.test"
    private val sub = origin + "/sub/" + "a".repeat(43)

    @Test
    fun pinnedResolverWithNoDefaultSocketFallback() {
        val order = mutableListOf<String>()
        val network = PortalNetwork(
            resolve = { listOf(InetAddress.getByAddress(byteArrayOf(1, 2, 3, 4))) },
            bind = { assertFalse(it.isConnected); order.add("bind") },
            protect = { assertFalse(it.isConnected); order.add("protect"); true },
            current = { true },
        )
        assertEquals("1.2.3.4", network.lookup("portal.example.test").single().hostAddress)
        network.sockets.createSocket().use { assertFalse(it.isConnected) }
        assertEquals(listOf("bind", "protect"), order)
        assertThrows(PortalNetworkException::class.java) { network.sockets.createSocket("example.test", 443) }
    }

    @Test
    fun protectFailureAndNetworkChangeCloseUnconnectedSockets() {
        var active = true
        var success = false
        lateinit var descriptor: Socket
        val network = PortalNetwork(
            resolve = { active = false; emptyList() },
            bind = { descriptor = it },
            protect = { if (success) active = false; success },
            current = { active },
        )
        fun rejected() = assertThrows(PortalNetworkException::class.java) { network.sockets.createSocket() }.code
        assertEquals(TransportError.PROTECT_UNAVAILABLE, rejected())
        assertTrue(descriptor.isClosed)
        success = true
        assertEquals(TransportError.PHYSICAL_CHANGED, rejected())
        assertTrue(descriptor.isClosed)
        active = true
        val e = assertThrows(PortalNetworkException::class.java) { network.lookup("example.test") }
        assertEquals(TransportError.PHYSICAL_CHANGED, e.code)
    }

    @Test
    fun noPhysicalNetworkRejectsBothPortalOperationsBeforeAnyLookup() = runBlocking {
        var captures = 0
        val portal = PortalFetcher { captures++; throw PortalNetworkException(TransportError.PHYSICAL_UNAVAILABLE) }
        val bootstrap = portal.fetchBootstrap(origin, "a".repeat(32)) as BootstrapFetchOutcome.Failed
        val profile = portal.fetchSubscription(sub) as SubscriptionFetchOutcome.Failed
        assertEquals(TransportError.PHYSICAL_UNAVAILABLE, bootstrap.transport)
        assertEquals(TransportError.PHYSICAL_UNAVAILABLE, profile.transport)
        for (wrong in listOf(origin + "/api/v1/overview", sub + "?extra", sub.replace("portal.", "foo@portal."))) {
            assertTrue(portal.fetchSubscription(wrong) is SubscriptionFetchOutcome.Failed)
        }
        assertEquals(2, captures)
    }
}
