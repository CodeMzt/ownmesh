// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Permission combination and clipboard linkage tests (docs/design/09 §1.3, 07 §3.3). */
class PermissionPolicyTest {
    @Test
    fun clipboardIsEffectiveOnlyWithControl() {
        assertFalse(AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, clipboard = false).effectiveClipboard)
        assertTrue(AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, clipboard = true).effectiveClipboard)
        assertFalse(AccessGrant(RemoteAccess.VIEW, FilesAccess.READ, clipboard = true).effectiveClipboard)
        assertFalse(AccessGrant(RemoteAccess.DENY, FilesAccess.WRITE, clipboard = true).effectiveClipboard)
        assertEquals(AccessGrant(RemoteAccess.VIEW, FilesAccess.READ, false), AccessGrant(RemoteAccess.VIEW, FilesAccess.READ, true).normalized())
        assertEquals(AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, true), AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, true).normalized())
    }

    @Test
    fun editingRemoteToViewOrDenyClearsClipboardAndClipboardToggleNeedsControl() {
        val controlClip = AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, clipboard = true)
        val view = PermissionPolicy.editRemote(controlClip, RemoteAccess.VIEW)
        assertEquals(RemoteAccess.VIEW, view.remote)
        assertFalse(view.clipboard)
        assertEquals(FilesAccess.READ, view.files)
        assertEquals(FilesAccess.READ, PermissionPolicy.editRemote(controlClip, RemoteAccess.DENY).files)

        val denied = AccessGrant(RemoteAccess.DENY)
        assertFalse(PermissionPolicy.editClipboard(denied, true).clipboard)
        assertFalse(PermissionPolicy.editClipboard(AccessGrant(RemoteAccess.VIEW), true).clipboard)
        val allowed = PermissionPolicy.editClipboard(AccessGrant(RemoteAccess.CONTROL), true)
        assertTrue(allowed.clipboard)
        assertTrue(allowed.effectiveClipboard)
        assertFalse(PermissionPolicy.editClipboard(allowed, false).clipboard)
        assertEquals(FilesAccess.WRITE, PermissionPolicy.editFiles(AccessGrant(), FilesAccess.WRITE).files)
    }

    @Test
    fun defaultDenyAndSavePayloadNormalization() {
        assertEquals(RemoteAccess.DENY, AccessGrant.DENY_ALL.remote)
        assertEquals(FilesAccess.DENY, AccessGrant.DENY_ALL.files)
        assertFalse(AccessGrant.DENY_ALL.clipboard)
        val payload = PermissionPolicy.forSave(AccessGrant(RemoteAccess.VIEW, FilesAccess.READ, clipboard = true))
        assertEquals(AccessGrant(RemoteAccess.VIEW, FilesAccess.READ, clipboard = false), payload)
    }

    @Test
    fun clipboardSendGateRequiresControlClipboardOwnershipAndValidText() {
        val grant = AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, clipboard = true)
        assertEquals(ClipboardGate.ALLOWED, PermissionPolicy.gateClipboardSend(grant, controlOwned = true, text = "hello"))
        assertEquals(ClipboardGate.ALLOWED, PermissionPolicy.gateClipboardSend(grant, controlOwned = true, text = "x".repeat(64 * 1024)))
        assertEquals(ClipboardGate.TOO_LARGE, PermissionPolicy.gateClipboardSend(grant, controlOwned = true, text = "x".repeat(64 * 1024 + 1)))
        // Multi-byte UTF-8 counts bytes, not chars.
        assertEquals(ClipboardGate.TOO_LARGE, PermissionPolicy.gateClipboardSend(grant, controlOwned = true, text = "你".repeat(21846)))
        assertEquals(ClipboardGate.CONTAINS_NUL, PermissionPolicy.gateClipboardSend(grant, controlOwned = true, text = "a\u0000b"))
        assertEquals(ClipboardGate.EMPTY, PermissionPolicy.gateClipboardSend(grant, controlOwned = true, text = ""))
        assertEquals(ClipboardGate.NOT_CONTROLLING, PermissionPolicy.gateClipboardSend(grant, controlOwned = false, text = "hello"))

        val viewClip = AccessGrant(RemoteAccess.VIEW, FilesAccess.DENY, clipboard = true)
        assertEquals(ClipboardGate.NOT_GRANTED, PermissionPolicy.gateClipboardSend(viewClip, controlOwned = true, text = "hello"))
        val noClip = AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, clipboard = false)
        assertEquals(ClipboardGate.NOT_GRANTED, PermissionPolicy.gateClipboardSend(noClip, controlOwned = true, text = "hello"))
        assertEquals(ClipboardGate.NOT_CONTROLLING, PermissionPolicy.gateClipboardReceive(grant, controlOwned = false))
        assertEquals(ClipboardGate.ALLOWED, PermissionPolicy.gateClipboardReceive(grant, controlOwned = true))
    }

    @Test
    fun connectionGatesCarrySpecificReasons() {
        val view = AccessGrant(RemoteAccess.VIEW, FilesAccess.DENY)
        assertEquals(ConnectCheck.ALLOWED, PermissionPolicy.checkRemoteConnect(view, true, true, false))
        assertEquals(ConnectCheck.NO_REMOTE_GRANT, PermissionPolicy.checkRemoteConnect(AccessGrant(), true, true, false))
        assertEquals(ConnectCheck.TARGET_OFFLINE, PermissionPolicy.checkRemoteConnect(view, false, true, false))
        assertEquals(ConnectCheck.TARGET_UNVERIFIED, PermissionPolicy.checkRemoteConnect(view, true, false, false))
        assertEquals(ConnectCheck.DATA_STALE, PermissionPolicy.checkRemoteConnect(view, true, true, true))
        assertEquals(ConnectCheck.NO_FILES_GRANT, PermissionPolicy.checkFilesConnect(view, true, true, false))
        val read = AccessGrant(files = FilesAccess.READ)
        assertEquals(ConnectCheck.ALLOWED, PermissionPolicy.checkFilesConnect(read, true, true, false))
        assertTrue(read.canReadFiles)
        assertFalse(read.canWriteFiles)
        assertTrue(AccessGrant(files = FilesAccess.WRITE).canWriteFiles)
        assertTrue(AccessGrant(RemoteAccess.VIEW).canViewRemote)
        assertFalse(AccessGrant(RemoteAccess.VIEW).canControlRemote)
        assertTrue(AccessGrant(RemoteAccess.CONTROL).canControlRemote)
    }

    @Test
    fun relevantChangesDisconnectOnlyWhenGrantTargetCertificateOrKeyChange() {
        val base = TargetBinding(
            "t1", "target", listOf("100.64.0.9"), "linux-ssh", "SHA256:abc", 3, "a".repeat(32),
            AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, clipboard = true),
        )
        // Display name is unsigned presentation data: renaming is not a relevant change.
        assertFalse(PermissionPolicy.relevantChange(base, base.copy(name = "renamed")))
        // An unrelated grant field change still affects the session snapshot; any grant change disconnects.
        assertTrue(PermissionPolicy.relevantChange(base, base.copy(grant = AccessGrant(RemoteAccess.VIEW, FilesAccess.READ))))
        assertTrue(PermissionPolicy.relevantChange(base, base.copy(certificateRevision = 4)))
        assertTrue(PermissionPolicy.relevantChange(base, base.copy(certificateId = "b".repeat(32))))
        assertTrue(PermissionPolicy.relevantChange(base, base.copy(sshHostFingerprint = "SHA256:def")))
        assertTrue(PermissionPolicy.relevantChange(base, base.copy(addresses = listOf("100.64.0.10"))))
        assertTrue(PermissionPolicy.relevantChange(base, null))
    }

    @Test
    fun dualRoleDevicesAreSelectableAsSourceAndTargetButNotEveryKind() {
        val dual = AccessParty("d1", "laptop", "Laptop", DeviceKind.CLIENT, DeviceStatus.ACTIVE, online = true)
        assertTrue(dual.sourceEligible)
        assertTrue(dual.targetEligible)
        assertTrue(dual.dualRole)
        val target = AccessParty("d2", "pc", "PC", DeviceKind.TARGET, DeviceStatus.ACTIVE, online = false)
        assertTrue(target.sourceEligible && target.targetEligible)
        val proxy = AccessParty("d3", "proxy", "Proxy", DeviceKind.PROXY_ONLY, DeviceStatus.ACTIVE, online = true)
        assertFalse(proxy.sourceEligible)
        assertFalse(proxy.targetEligible)
        val infra = AccessParty("d4", "server", "Server", DeviceKind.INFRASTRUCTURE, DeviceStatus.ACTIVE, online = true)
        assertFalse(infra.sourceEligible || infra.targetEligible)
        val pending = AccessParty("d5", "new", "New", DeviceKind.CLIENT, DeviceStatus.PENDING, online = false)
        assertFalse(pending.sourceEligible || pending.targetEligible)
        val disabled = AccessParty("d6", "old", "Old", DeviceKind.TARGET, DeviceStatus.DISABLED, online = false)
        assertFalse(disabled.dualRole)
    }
}
