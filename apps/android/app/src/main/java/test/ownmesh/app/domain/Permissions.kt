// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

/**
 * Permission model (docs/design/09 §1.3, 04 §5, 07 §3.3).
 * A grant is (remote ∈ deny/view/control, files ∈ deny/read/write, clipboard ∈ bool) with
 * clipboard effective only when remote=control. Missing pairs are deny. Grants come from the
 * verified signed inventory, never from the /devices display read model.
 */
enum class RemoteAccess(val wire: String) {
    DENY("deny"), VIEW("view"), CONTROL("control");

    companion object {
        fun fromWire(value: String?): RemoteAccess = entries.firstOrNull { it.wire == value } ?: DENY
    }
}

enum class FilesAccess(val wire: String) {
    DENY("deny"), READ("read"), WRITE("write");

    companion object {
        fun fromWire(value: String?): FilesAccess = entries.firstOrNull { it.wire == value } ?: DENY
    }
}

data class AccessGrant(
    val remote: RemoteAccess = RemoteAccess.DENY,
    val files: FilesAccess = FilesAccess.DENY,
    val clipboard: Boolean = false,
) {
    /** Clipboard is effective only when remote == control. */
    val effectiveClipboard: Boolean get() = remote == RemoteAccess.CONTROL && clipboard

    val canViewRemote: Boolean get() = remote == RemoteAccess.VIEW || remote == RemoteAccess.CONTROL
    val canControlRemote: Boolean get() = remote == RemoteAccess.CONTROL
    val canReadFiles: Boolean get() = files == FilesAccess.READ || files == FilesAccess.WRITE
    val canWriteFiles: Boolean get() = files == FilesAccess.WRITE
    val canUseClipboard: Boolean get() = effectiveClipboard

    fun normalized(): AccessGrant = if (remote == RemoteAccess.CONTROL) this else copy(clipboard = false)

    companion object {
        val DENY_ALL = AccessGrant()
    }
}

/** Editor state for one source->target rule; nothing is persisted until a single Save. */
data class GrantDraft(
    val sourceId: String,
    val targetId: String,
    val grant: AccessGrant = AccessGrant.DENY_ALL,
    val dirty: Boolean = false,
    val saving: Boolean = false,
    val savedOnce: Boolean = false,
    val errorKey: String? = null,
)

enum class ClipboardGate {
    ALLOWED,
    NOT_GRANTED,
    NOT_CONTROLLING,
    EMPTY,
    TOO_LARGE,
    CONTAINS_NUL,
}

enum class ConnectCheck {
    ALLOWED,
    NO_REMOTE_GRANT,
    NO_FILES_GRANT,
    TARGET_OFFLINE,
    TARGET_UNVERIFIED,
    DATA_STALE,
    REVOKED,
}

object PermissionPolicy {
    const val MAX_CLIPBOARD_BYTES = 64 * 1024

    fun editRemote(grant: AccessGrant, remote: RemoteAccess): AccessGrant =
        grant.copy(remote = remote, clipboard = if (remote == RemoteAccess.CONTROL) grant.clipboard else false)

    fun editFiles(grant: AccessGrant, files: FilesAccess): AccessGrant = grant.copy(files = files)

    /** Clipboard toggle only has effect with remote=control; otherwise it is forced off. */
    fun editClipboard(grant: AccessGrant, enabled: Boolean): AccessGrant =
        grant.copy(clipboard = enabled && grant.remote == RemoteAccess.CONTROL)

    /** Normalized payload for PUT /api/v1/access/rules/{source}/{target}. */
    fun forSave(grant: AccessGrant): AccessGrant = grant.normalized()

    fun clipboardBytes(text: String): Int = text.toByteArray(Charsets.UTF_8).size

    fun gateClipboardSend(grant: AccessGrant, controlOwned: Boolean, text: String): ClipboardGate {
        if (!grant.effectiveClipboard) return ClipboardGate.NOT_GRANTED
        if (!controlOwned) return ClipboardGate.NOT_CONTROLLING
        if (text.isEmpty()) return ClipboardGate.EMPTY
        if (text.indexOf('\u0000') >= 0) return ClipboardGate.CONTAINS_NUL
        if (clipboardBytes(text) > MAX_CLIPBOARD_BYTES) return ClipboardGate.TOO_LARGE
        return ClipboardGate.ALLOWED
    }

    fun gateClipboardReceive(grant: AccessGrant, controlOwned: Boolean): ClipboardGate {
        if (!grant.effectiveClipboard) return ClipboardGate.NOT_GRANTED
        if (!controlOwned) return ClipboardGate.NOT_CONTROLLING
        return ClipboardGate.ALLOWED
    }

    /** Connection gate from the verified grant snapshot; UI-disabled actions carry a reason. */
    fun checkRemoteConnect(grant: AccessGrant, targetOnline: Boolean, targetVerified: Boolean, dataStale: Boolean): ConnectCheck = when {
        !grant.canViewRemote -> ConnectCheck.NO_REMOTE_GRANT
        dataStale -> ConnectCheck.DATA_STALE
        !targetOnline -> ConnectCheck.TARGET_OFFLINE
        !targetVerified -> ConnectCheck.TARGET_UNVERIFIED
        else -> ConnectCheck.ALLOWED
    }

    fun checkFilesConnect(grant: AccessGrant, targetOnline: Boolean, targetVerified: Boolean, dataStale: Boolean): ConnectCheck = when {
        !grant.canReadFiles -> ConnectCheck.NO_FILES_GRANT
        dataStale -> ConnectCheck.DATA_STALE
        !targetOnline -> ConnectCheck.TARGET_OFFLINE
        !targetVerified -> ConnectCheck.TARGET_UNVERIFIED
        else -> ConnectCheck.ALLOWED
    }

    /**
     * A refresh that changes relevant grant/target/key content disconnects active sessions
     * (09 §1.3 rule 1); unrelated revisions do not.
     */
    fun relevantChange(previous: TargetBinding?, next: TargetBinding?): Boolean {
        if (previous == null || next == null) return previous != next
        return previous.grant.normalized() != next.grant.normalized() ||
            previous.addresses != next.addresses ||
            previous.transport != next.transport ||
            previous.sshHostFingerprint != next.sshHostFingerprint ||
            previous.certificateRevision != next.certificateRevision ||
            previous.certificateId != next.certificateId
    }
}

/** Target material captured from the verified signed inventory. */
data class TargetBinding(
    val targetId: String,
    val name: String,
    val addresses: List<String>,
    val transport: String,
    val sshHostFingerprint: String,
    val certificateRevision: Long,
    val certificateId: String,
    val grant: AccessGrant,
)

/** A device that may act as a source and/or target (client/target kinds only, active only). */
data class AccessParty(
    val id: String,
    val name: String,
    val title: String,
    val kind: DeviceKind,
    val status: DeviceStatus,
    val online: Boolean,
) {
    val sourceEligible: Boolean get() = status == DeviceStatus.ACTIVE && (kind == DeviceKind.CLIENT || kind == DeviceKind.TARGET)
    val targetEligible: Boolean get() = status == DeviceStatus.ACTIVE && (kind == DeviceKind.CLIENT || kind == DeviceKind.TARGET)
    /** Dual-role devices can be selected as either source or target (never the same pair). */
    val dualRole: Boolean get() = sourceEligible && targetEligible
}
