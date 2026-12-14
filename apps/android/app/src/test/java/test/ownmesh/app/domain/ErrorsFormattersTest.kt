// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.util.Locale

class ErrorsFormattersTest {
    @Test
    fun problemJsonIsParsedByMachineCodeNotServerProse() {
        val body = """
            {"type":"urn:ownmesh:problem:device_state_invalid","title":"Conflict","status":409,
             "detail":"sensitive prose that must never be rendered","code":"device_state_invalid",
             "request_id":"req_123","retryable":false,"recovery":"reset-enrollment",
             "errors":[{"pointer":"/name","code":"invalid","detail":"bad"}]}
        """.trimIndent()
        val problem = Problem.parse(409, body)
        assertEquals("device_state_invalid", problem.code)
        assertEquals(409, problem.status)
        assertEquals("req_123", problem.requestId)
        assertEquals("reset-enrollment", problem.recovery)
        assertEquals(false, problem.retryable)
        assertEquals(1, problem.errors.size)
        assertEquals("/name", problem.errors.single().pointer)
        assertEquals("errors.deviceStateInvalid", ErrorCatalog.keyFor(problem.code))

        val rate = Problem.parse(429, """{"code":"rate_limited","retry_after_s":17}""", null)
        assertEquals(17, rate.retryAfterSeconds)
        val fallback = Problem.parse(503, "upstream down")
        assertEquals("unavailable", fallback.code)
        assertNull(fallback.retryAfterSeconds)
        assertEquals("errors.serviceUnavailable", ErrorCatalog.keyFor(fallback.code))
        assertEquals("errors.bundleConsumed", ErrorCatalog.keyFor("bootstrap_consumed"))
        assertEquals("errors.trustAnchorMismatch", ErrorCatalog.keyFor("trust_anchor_mismatch"))
        assertEquals("errors.vpnEngineUnavailable", ErrorCatalog.keyFor("vpn_engine_unavailable"))
        assertEquals("errors.timeout", ErrorCatalog.keyFor("headscale_timeout"))
        assertEquals("errors.stepUpFailed", ErrorCatalog.keyFor("step_up_failed"))
        assertEquals("errors.freshLoginRequired", ErrorCatalog.keyFor("fresh_login_required"))
        assertEquals("errors.maintenance", ErrorCatalog.keyFor("maintenance_in_progress"))
        assertEquals("errors.generic", ErrorCatalog.keyFor("something_new"))
    }

    @Test
    fun apiExceptionExposesStableCodeAndStatus() {
        val problem = Problem.parse(403, """{"code":"fresh_login_required"}""")
        val e = ApiException(problem = problem)
        assertEquals("fresh_login_required", e.code)
        assertEquals(403, e.status)
        val transport = ApiException(transport = TransportError.NETWORK)
        assertEquals("network_unreachable", transport.code)
        assertNull(transport.status)
        assertEquals("errors.networkUnreachable", ErrorCatalog.keyFor(transport))
        assertEquals("errors.generic", ErrorCatalog.keyFor(IllegalStateException("x")))
    }

    @Test
    fun freshnessNeverTreatsStaleOrFutureDatedDataAsLive() {
        val now = Instant.parse("2026-01-01T00:00:00Z")
        assertFalse(Freshness.isStale(now.minusSeconds(9), now, Freshness.LIVE_STALE_AFTER_MS))
        assertTrue(Freshness.isStale(now.minusSeconds(11), now, Freshness.LIVE_STALE_AFTER_MS))
        assertTrue(Freshness.isStale(now.minusSeconds(46), now, Freshness.INVENTORY_STALE_AFTER_MS))
        assertFalse(Freshness.isStale(now.minusSeconds(44), now, Freshness.INVENTORY_STALE_AFTER_MS))
        assertTrue(Freshness.isFutureDated(now.plusSeconds(30), now))
        assertFalse(Freshness.isFutureDated(now.plusSeconds(2), now))
        assertTrue(Freshness.hasLargeClockSkew(now.plusSeconds(120), now))
        assertFalse(Freshness.hasLargeClockSkew(now.plusSeconds(5), now))
        assertFalse(Freshness.hasLargeClockSkew(null, now))
    }

    @Test
    fun formattersAreLocaleAwareAndKeepGapsAsDashes() {
        assertEquals("—", ByteFormat.format(null))
        assertEquals("—", ByteFormat.format(-1))
        assertEquals("512 B", ByteFormat.format(512, Locale.US))
        assertEquals("1.5 KB", ByteFormat.format(1536, Locale.US))
        assertEquals("1,5 KB", ByteFormat.format(1536, Locale.GERMANY))
        assertEquals("2.0 MB", ByteFormat.format(2L * 1024 * 1024, Locale.US))
        assertEquals("—", ByteFormat.formatRate(null, Locale.US))
        assertEquals("1.0 KB/s", ByteFormat.formatRate(1024, Locale.US))
        assertEquals(RelativeTime.Value(0, RelativeTime.Unit.SECONDS), RelativeTime.since(Instant.parse("2026-01-01T00:00:05Z"), Instant.parse("2026-01-01T00:00:00Z")))
        assertEquals(RelativeTime.Value(12, RelativeTime.Unit.SECONDS), RelativeTime.since(Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2026-01-01T00:00:12Z")))
        assertEquals(RelativeTime.Value(3, RelativeTime.Unit.MINUTES), RelativeTime.since(Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2026-01-01T00:03:10Z")))
        assertEquals(RelativeTime.Value(2, RelativeTime.Unit.HOURS), RelativeTime.since(Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2026-01-01T02:00:00Z")))
        assertEquals(RelativeTime.Value(2, RelativeTime.Unit.DAYS), RelativeTime.since(Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2026-01-03T00:00:00Z")))
        assertNull(RelativeTime.since(null, Instant.parse("2026-01-03T00:00:00Z")))
    }

    @Test
    fun semverGateFailsClosedForUnparsableVersions() {
        assertTrue(Semver.isAtLeast("1.0.0", "1.0.0"))
        assertTrue(Semver.isAtLeast("1.2.0", "1.0.0"))
        assertFalse(Semver.isAtLeast("0.9.9", "1.0.0"))
        assertTrue(Semver.isAtLeast("1.0.0", null))
        assertFalse(Semver.isAtLeast("dev", "1.0.0"))
        assertFalse(Semver.isAtLeast("1.0.0", "not-a-version"))
        assertEquals(Triple(1, 2, 3), Semver.parse("1.2.3-beta.1"))
    }

    @Test
    fun overviewTrafficIsStaleWhenFlaggedOrOlderThanTenSeconds() {
        val now = Instant.parse("2026-01-01T00:00:20Z")
        val freshTraffic = OverviewTraffic(available = true, uploadBytes = 100, downloadBytes = 200, stale = false)
        val overview = Overview(
            collectedAt = now.minusSeconds(5),
            services = listOf(OverviewService("egress", "active")),
            egress = OverviewEgress(EgressPhase.ACTIVE),
            traffic = freshTraffic,
            inventoryRevision = 4,
            inventoryStale = false,
            counts = mapOf(DeviceStatus.ACTIVE to 2),
            activity = emptyList(),
            fetchedAt = now.minusSeconds(5),
        )
        assertFalse(overview.isTrafficStale(now))
        assertTrue(overview.copy(fetchedAt = now.minusSeconds(11)).isTrafficStale(now))
        assertTrue(overview.copy(traffic = freshTraffic.copy(stale = true)).isTrafficStale(now))
        assertTrue(overview.copy(traffic = null).isTrafficStale(now))
        assertTrue(overview.copy(traffic = freshTraffic.copy(available = false)).isTrafficStale(now))
        assertTrue(EgressPhase.ACTIVE.available)
        assertTrue(EgressPhase.DEGRADED.available)
        assertFalse(EgressPhase.PENDING.available)
        assertEquals(EgressPhase.PENDING, EgressPhase.fromWire("pending"))
        assertEquals(EgressPhase.UNKNOWN, EgressPhase.fromWire("weird"))
    }
}
