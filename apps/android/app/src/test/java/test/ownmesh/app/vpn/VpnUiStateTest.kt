// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import test.ownmesh.app.domain.Freshness

class VpnUiStateTest {
    @Test
    fun finalProfileNeedsALiveBoundSnapshot() {
        val final = VpnSnapshot(state = VpnSnapshot.CONNECTED, phase = "final", updatedAtMs = 100)
        val live = VpnUiState(final, binding = true, nowMs = final.updatedAtMs)
        assertTrue(live.isFinalRunning)
        assertFalse(live.copy(snapshot = final.copy(phase = "join")).isFinalRunning)
        assertFalse(live.copy(snapshot = final.copy(state = VpnSnapshot.RECONNECTING)).isFinalRunning)
        assertTrue(live.copy(binding = false).isUnknown)
        assertTrue(live.copy(nowMs = final.updatedAtMs - 1).isUnknown)
        assertTrue(live.copy(nowMs = final.updatedAtMs + Freshness.VPN_SNAPSHOT_STALE_AFTER_MS + 1).isUnknown)
    }
}
