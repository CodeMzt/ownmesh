// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

/**
 * File transfer queue state machine (docs/design/07 §3.7, 09 §6.4, 03 §7.5).
 * Honest states only: a transfer is COMPLETED only after host readback + atomic no-replace
 * commit (upload) or client-local size/SHA-256 verification + fsync + no-overwrite commit
 * (download). At most one active upload and one active download run concurrently; the queue is
 * bounded to 32 items. Internal temp/trash paths are never displayed, asked for, or persisted.
 */
enum class TransferDirection { UPLOAD, DOWNLOAD }

enum class TransferState {
    QUEUED, RUNNING, PAUSED, VERIFYING, COMMITTING, COMPLETED,
    FAILED, CANCELLING, CANCELLED, RESUMABLE, NEEDS_RESELECT,
}

enum class TransferError(val retryable: Boolean) {
    CONFLICT_DESTINATION_EXISTS(false),
    HOST_TRANSFER_EXPIRED(false),
    RESUME_REJECTED(false),
    BINDING_MISMATCH(false),
    PREFIX_MISMATCH(false),
    SOURCE_CHANGED(false),
    PERMISSION_DENIED(false),
    LOCAL_GRANT_LOST(false),
    NOT_CONFIGURED(false),
    NATIVE_UNAVAILABLE(false),
    INTEGRITY(true),
    NETWORK(true),
    CANCELLED(false),
    UNKNOWN(true),
    ;

    companion object {
        /** Maps canonical host/remote-go transfer error codes to [TransferError]. */
        fun fromCode(code: String?): TransferError = when (code?.lowercase()) {
            "destination_exists" -> CONFLICT_DESTINATION_EXISTS
            "unauthorized_binding" -> BINDING_MISMATCH
            "transfer_not_found" -> HOST_TRANSFER_EXPIRED
            "prefix_mismatch" -> PREFIX_MISMATCH
            "source_changed" -> SOURCE_CHANGED
            "digest_mismatch" -> INTEGRITY
            "not_configured" -> NOT_CONFIGURED
            "native_unavailable", "op_not_registered", "unsupported" -> NATIVE_UNAVAILABLE
            "permission_denied", "policy_denied", "forbidden" -> PERMISSION_DENIED
            "cancelled", "canceled" -> CANCELLED
            "network", "timeout", "transport_failed", "connection_lost", "io_error" -> NETWORK
            else -> UNKNOWN
        }
    }
}

data class TransferItem(
    val id: String,
    val direction: TransferDirection,
    /** UI label from the user's selection; never written to the encrypted journal. */
    val displayName: String,
    val state: TransferState = TransferState.QUEUED,
    val bytesTotal: Long = 0,
    val bytesTransferred: Long = 0,
    val error: TransferError? = null,
    val conflict: Boolean = false,
    val pausedByBackground: Boolean = false,
    val resumedFromPercent: Int? = null,
    val rateLimitBytesPerSecond: Long = 0,
) {
    val progressPercent: Int
        get() = if (bytesTotal <= 0) 0 else ((bytesTransferred * 100) / bytesTotal).toInt().coerceIn(0, 100)
    val isTerminal: Boolean get() = state == TransferState.COMPLETED || state == TransferState.CANCELLED
    val isActive: Boolean get() = state == TransferState.RUNNING || state == TransferState.VERIFYING || state == TransferState.COMMITTING
}

sealed interface QueueMutation {
    data class Updated(val queue: List<TransferItem>, val item: TransferItem? = null, val rejected: String? = null) : QueueMutation
}

enum class ConflictChoice { RENAME, SKIP, CANCEL }

enum class ReselectOutcome {
    /** Same binding hash, source size/mtime and prefix digest; host accepted the same-principal transfer. */
    RESUME_FROM_PREFIX,
    /** Host transfer record expired or is missing: prompt Restart / Cancel. */
    HOST_EXPIRED_RESTART,
    /** Wrong or moved selection: restart from zero with a notice (never a silent wrong-file resume). */
    WRONG_SELECTION_RESTART,
    /** Prefix digest mismatch: restart from zero, never append. */
    PREFIX_MISMATCH_RESTART,
    /** Malicious/mismatched host response: fail closed, never reveal another transfer's identifiers. */
    FAIL_CLOSED,
}

object TransferQueue {
    const val MAX_QUEUE = 32
    const val MAX_CHUNK_BYTES = 65536
    val RATE_PRESETS: List<Long> = listOf(0L, 256L * 1024, 1024L * 1024, 4L * 1024 * 1024, 10L * 1024 * 1024)

    fun enqueue(queue: List<TransferItem>, item: TransferItem): QueueMutation.Updated =
        if (queue.size >= MAX_QUEUE) QueueMutation.Updated(queue, rejected = "queue_full")
        else QueueMutation.Updated(queue + item, item = item)

    fun nextRunnable(queue: List<TransferItem>, direction: TransferDirection): TransferItem? {
        if (queue.any { it.direction == direction && it.isActive }) return null
        return queue.firstOrNull { it.direction == direction && it.state == TransferState.QUEUED }
    }

    fun start(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.state != TransferState.QUEUED) return@mutate item to "invalid_state"
        if (queue.any { it.id != id && it.direction == item.direction && it.isActive }) return@mutate item to "direction_busy"
        item.copy(state = TransferState.RUNNING) to null
    }

    /** Pause after the current chunk; safe only while running. */
    fun pause(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        when (item.state) {
            TransferState.RUNNING -> item.copy(state = TransferState.PAUSED) to null
            TransferState.VERIFYING, TransferState.COMMITTING -> item to "not_pausable"
            else -> item to "invalid_state"
        }
    }

    /** Background pause: pauses after the current chunk and remembers why. */
    fun pauseForBackground(queue: List<TransferItem>): List<TransferItem> =
        queue.map { if (it.state == TransferState.RUNNING) it.copy(state = TransferState.PAUSED, pausedByBackground = true) else it }

    /** Resume puts the item back into the FIFO (the scheduler starts it when the direction is idle). */
    fun resume(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        when (item.state) {
            TransferState.PAUSED, TransferState.RESUMABLE ->
                item.copy(state = TransferState.QUEUED, pausedByBackground = false, error = null) to null
            else -> item to "invalid_state"
        }
    }

    /** Marks host acceptance of a resumed upload, labelling "Resumed from {percent}%" once. */
    fun markResumed(queue: List<TransferItem>, id: String, resumedFromPercent: Int): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.state != TransferState.QUEUED && item.state != TransferState.RUNNING) return@mutate item to "invalid_state"
        item.copy(resumedFromPercent = resumedFromPercent, bytesTransferred = maxOf(item.bytesTransferred, 0)) to null
    }

    /**
     * Cancel: during VERIFYING/COMMITTING the caller must prevent the commit; the item ends
     * CANCELLED and no destination is touched. Uploads with bytes > 0 require host abort.
     */
    fun cancel(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.isTerminal) return@mutate item to "invalid_state"
        if (item.state == TransferState.VERIFYING || item.state == TransferState.COMMITTING) {
            item.copy(state = TransferState.CANCELLED, error = TransferError.CANCELLED) to null
        } else {
            item.copy(state = TransferState.CANCELLED, error = TransferError.CANCELLED) to null
        }
    }

    /** True when cancel must send host abort(transfer_id) to remove the host-owned temp. */
    fun requiresHostAbort(item: TransferItem): Boolean =
        item.direction == TransferDirection.UPLOAD && item.bytesTransferred > 0 && item.state == TransferState.CANCELLED

    /** Retry is only for retryable non-conflict failures; conflicts require Rename/Skip/Cancel. */
    fun retry(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.state != TransferState.FAILED) return@mutate item to "invalid_state"
        if (item.conflict || item.error == TransferError.CONFLICT_DESTINATION_EXISTS) return@mutate item to "conflict_requires_choice"
        if (item.error != null && !item.error.retryable) return@mutate item to "not_retryable"
        item.copy(state = TransferState.QUEUED, error = null, bytesTransferred = 0) to null
    }

    fun resolveConflict(queue: List<TransferItem>, id: String, choice: ConflictChoice, newName: String? = null): QueueMutation.Updated =
        mutate(queue, id) { item ->
            if (!item.conflict) return@mutate item to "no_conflict"
            when (choice) {
                ConflictChoice.RENAME -> {
                    val valid = newName != null && validateNewName(newName) == null
                    if (!valid) item to "invalid_name"
                    else item.copy(displayName = newName!!, state = TransferState.QUEUED, conflict = false, error = null, bytesTransferred = 0) to null
                }
                ConflictChoice.SKIP -> item.copy(state = TransferState.CANCELLED, conflict = false, error = null) to null
                ConflictChoice.CANCEL -> item.copy(state = TransferState.CANCELLED, conflict = false, error = TransferError.CANCELLED) to null
            }
        }

    fun onProgress(queue: List<TransferItem>, id: String, bytes: Long): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.state != TransferState.RUNNING) return@mutate item to "invalid_state"
        // Percent never moves backward.
        item.copy(bytesTransferred = bytes.coerceIn(item.bytesTransferred, item.bytesTotal)) to null
    }

    fun onVerifying(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.state != TransferState.RUNNING) return@mutate item to "invalid_state"
        item.copy(state = TransferState.VERIFYING) to null
    }

    fun onCommitting(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.state != TransferState.VERIFYING) return@mutate item to "invalid_state"
        item.copy(state = TransferState.COMMITTING) to null
    }

    fun onCompleted(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.state != TransferState.COMMITTING) return@mutate item to "invalid_state"
        item.copy(state = TransferState.COMPLETED, bytesTransferred = item.bytesTotal, error = null) to null
    }

    fun onFailed(queue: List<TransferItem>, id: String, error: TransferError): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.isTerminal) return@mutate item to "invalid_state"
        val conflict = error == TransferError.CONFLICT_DESTINATION_EXISTS
        val nextState = when {
            conflict -> TransferState.FAILED
            error == TransferError.LOCAL_GRANT_LOST -> TransferState.NEEDS_RESELECT
            error.retryable && item.bytesTransferred > 0 -> TransferState.RESUMABLE
            else -> TransferState.FAILED
        }
        item.copy(state = nextState, error = error, conflict = conflict) to null
    }

    /** Local SAF grant missing/expired or root moved: needs reselect, never silent resume. */
    fun markNeedsReselect(queue: List<TransferItem>, id: String): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.isTerminal) return@mutate item to "invalid_state"
        item.copy(state = TransferState.NEEDS_RESELECT, error = TransferError.LOCAL_GRANT_LOST) to null
    }

    fun reselectOutcome(
        bindingHashMatches: Boolean,
        sourceSizeAndMtimeMatch: Boolean,
        prefixDigestMatches: Boolean,
        hostRecordValid: Boolean,
        hostResponseConsistent: Boolean = true,
    ): ReselectOutcome = when {
        !hostResponseConsistent -> ReselectOutcome.FAIL_CLOSED
        !hostRecordValid -> ReselectOutcome.HOST_EXPIRED_RESTART
        !bindingHashMatches -> ReselectOutcome.WRONG_SELECTION_RESTART
        !sourceSizeAndMtimeMatch || !prefixDigestMatches -> ReselectOutcome.PREFIX_MISMATCH_RESTART
        else -> ReselectOutcome.RESUME_FROM_PREFIX
    }

    fun applyReselect(queue: List<TransferItem>, id: String, outcome: ReselectOutcome): QueueMutation.Updated = mutate(queue, id) { item ->
        if (item.state != TransferState.NEEDS_RESELECT) return@mutate item to "invalid_state"
        when (outcome) {
            ReselectOutcome.RESUME_FROM_PREFIX ->
                item.copy(state = TransferState.QUEUED, error = null, resumedFromPercent = item.progressPercent) to null
            ReselectOutcome.HOST_EXPIRED_RESTART ->
                item.copy(state = TransferState.FAILED, error = TransferError.HOST_TRANSFER_EXPIRED, bytesTransferred = 0) to null
            ReselectOutcome.WRONG_SELECTION_RESTART, ReselectOutcome.PREFIX_MISMATCH_RESTART ->
                // Restart from zero with a notice; never append to a wrong or mismatched selection.
                item.copy(
                    state = TransferState.QUEUED,
                    error = null,
                    bytesTransferred = 0,
                    resumedFromPercent = null,
                ) to null
            ReselectOutcome.FAIL_CLOSED ->
                item.copy(state = TransferState.FAILED, error = TransferError.RESUME_REJECTED, conflict = false) to null
        }
    }

    fun setRateLimit(queue: List<TransferItem>, id: String, bytesPerSecond: Long): QueueMutation.Updated = mutate(queue, id) { item ->
        item.copy(rateLimitBytesPerSecond = bytesPerSecond.coerceAtLeast(0)) to null
    }

    fun remove(queue: List<TransferItem>, id: String): List<TransferItem> =
        queue.filterNot { it.id == id && it.state != TransferState.RUNNING && it.state != TransferState.VERIFYING && it.state != TransferState.COMMITTING }

    /** Destination names reject path separators, traversal, control characters and empty names. */
    fun validateNewName(name: String): String? {
        val trimmed = name.trim()
        return when {
            trimmed.isEmpty() -> "empty_name"
            trimmed.length > 240 -> "name_too_long"
            trimmed == "." || trimmed == ".." -> "invalid_name"
            trimmed.any { it == '/' || it == '\\' || it.code < 0x20 || it == '\u007f' } -> "invalid_name"
            trimmed.endsWith(".") || trimmed.endsWith(" ") -> "invalid_name"
            trimmed.startsWith(".ownmesh-part-") || trimmed.startsWith(".ownmesh-trash") || trimmed.startsWith(".ownmesh-dl-") -> "reserved_name"
            else -> null
        }
    }

    private fun mutate(queue: List<TransferItem>, id: String, block: (TransferItem) -> Pair<TransferItem, String?>): QueueMutation.Updated {
        val index = queue.indexOfFirst { it.id == id }
        if (index < 0) return QueueMutation.Updated(queue, rejected = "not_found")
        val (updated, error) = block(queue[index])
        if (error != null) return QueueMutation.Updated(queue, item = queue[index], rejected = error)
        val next = queue.toMutableList()
        next[index] = updated
        return QueueMutation.Updated(next, item = updated)
    }
}
