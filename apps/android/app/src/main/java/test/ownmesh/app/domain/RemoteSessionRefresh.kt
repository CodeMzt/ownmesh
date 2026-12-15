// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.util.concurrent.atomic.AtomicLong

/** Effect of a verified inventory refresh on the active remote session. */
enum class RemoteRefreshAction { KEEP, DOWNGRADE, END }

enum class RemoteRefreshReason { NONE, TARGET_GONE, TARGET_REVOKED, BINDING_CHANGED, GRANT_CHANGED }

data class RemoteRefreshDecision(
    val action: RemoteRefreshAction,
    val binding: TargetBinding? = null,
    val reason: RemoteRefreshReason = RemoteRefreshReason.NONE,
)

/**
 * Pure refresh rules for an active remote session (docs/design/09 §1.3 rule 1 and §2.3 rule 7,
 * 08 §4.3). Only the active target's real verified [TargetBinding] before/after snapshots are
 * compared. Unrelated target changes and expiry-only refreshes never end or downgrade it.
 */
object RemoteSessionRefresh {
    fun bindingOf(target: TrustedTarget): TargetBinding = TargetBinding(
        targetId = target.targetId,
        name = target.name,
        addresses = target.addresses,
        transport = target.transport,
        sshHostFingerprint = target.sshHostFingerprint,
        certificateRevision = target.certificateRevision,
        certificateId = target.certificateId,
        grant = target.grant,
    )

    fun bindingOf(state: InventoryTrustState, targetId: String): TargetBinding? =
        state.targets[targetId]?.let(::bindingOf)

    private fun bindingChanged(previous: TargetBinding, next: TargetBinding): Boolean =
        previous.targetId != next.targetId ||
            previous.addresses != next.addresses ||
            previous.transport != next.transport ||
            previous.sshHostFingerprint != next.sshHostFingerprint ||
            previous.certificateRevision != next.certificateRevision ||
            previous.certificateId != next.certificateId

    fun decide(
        previous: InventoryTrustState,
        next: InventoryTrustState,
        activeTargetId: String?,
        stage: RemoteStage,
    ): RemoteRefreshDecision {
        if (activeTargetId == null || stage == RemoteStage.IDLE || stage == RemoteStage.ENDED) {
            return RemoteRefreshDecision(RemoteRefreshAction.KEEP)
        }
        val revoked = activeTargetId in next.revokedTargetIds
        val previousBinding = bindingOf(previous, activeTargetId)
        val nextBinding = bindingOf(next, activeTargetId)?.takeUnless { revoked }
        if (nextBinding == null) {
            return RemoteRefreshDecision(
                RemoteRefreshAction.END,
                reason = if (revoked) RemoteRefreshReason.TARGET_REVOKED else RemoteRefreshReason.TARGET_GONE,
            )
        }
        if (previousBinding == null) {
            return RemoteRefreshDecision(RemoteRefreshAction.END, nextBinding, RemoteRefreshReason.TARGET_GONE)
        }
        if (!PermissionPolicy.relevantChange(previousBinding, nextBinding)) {
            return RemoteRefreshDecision(RemoteRefreshAction.KEEP, nextBinding)
        }
        if (bindingChanged(previousBinding, nextBinding)) {
            return RemoteRefreshDecision(RemoteRefreshAction.END, nextBinding, RemoteRefreshReason.BINDING_CHANGED)
        }
        if (!nextBinding.grant.normalized().canViewRemote) {
            return RemoteRefreshDecision(RemoteRefreshAction.END, nextBinding, RemoteRefreshReason.GRANT_CHANGED)
        }
        return RemoteRefreshDecision(RemoteRefreshAction.DOWNGRADE, nextBinding, RemoteRefreshReason.GRANT_CHANGED)
    }

    /** Apply a decision through the existing remote-session model. */
    fun apply(remote: RemoteSessionState, decision: RemoteRefreshDecision): RemoteSessionState = when (decision.action) {
        RemoteRefreshAction.KEEP -> remote
        RemoteRefreshAction.DOWNGRADE -> RemoteDesktopPolicy.onGrantRefresh(
            remote,
            decision.binding?.grant ?: AccessGrant.DENY_ALL,
        )
        RemoteRefreshAction.END -> RemoteDesktopPolicy.onGrantRefresh(remote, AccessGrant.DENY_ALL)
    }
}

/**
 * Monotonic fence for asynchronous remote-engine work. A token is accepted only while it is
 * the current session; starting or closing a session invalidates earlier tokens so an old
 * native response, call error or event cannot mutate or disconnect a newer session.
 */
class RemoteSessionFence {
    private val sequence = AtomicLong(0L)

    val current: Long get() = sequence.get()

    fun begin(): Long = sequence.incrementAndGet()

    fun invalidate() {
        sequence.incrementAndGet()
    }

    fun isCurrent(token: Long): Boolean = token == sequence.get()
}
