// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** File transfer queue, conflicts, cancel-before-commit and needs_reselect tests (09 §6.4, 07 §3.7). */
class TransferQueueTest {
    private fun item(id: String, direction: TransferDirection = TransferDirection.UPLOAD, total: Long = 1000) =
        TransferItem(id = id, direction = direction, displayName = "$id.bin", bytesTotal = total)

    @Test
    fun queueIsBoundedTo32AndOneActiveTransferPerDirection() {
        var queue = emptyList<TransferItem>()
        repeat(32) { queue = (TransferQueue.enqueue(queue, item("u$it")) as QueueMutation.Updated).queue }
        assertEquals(32, queue.size)
        val full = TransferQueue.enqueue(queue, item("extra"))
        assertEquals("queue_full", full.rejected)
        assertEquals(32, full.queue.size)

        var running = TransferQueue.start(queue.dropLast(1), "u0").queue
        assertNull(TransferQueue.nextRunnable(running, TransferDirection.UPLOAD))
        val second = TransferQueue.start(running, "u1")
        assertEquals("direction_busy", second.rejected)
        // A download may run concurrently with the active upload.
        running = (TransferQueue.enqueue(running, item("d0", TransferDirection.DOWNLOAD)) as QueueMutation.Updated).queue
        assertEquals("d0", TransferQueue.nextRunnable(running, TransferDirection.DOWNLOAD)?.id)
        assertNotNull(TransferQueue.start(running, "d0").item?.takeIf { it.state == TransferState.RUNNING })
    }

    @Test
    fun progressIsMonotonicAndCompletionRequiresVerifyingAndCommitting() {
        var q = TransferQueue.start(listOf(item("a")), "a").queue
        q = TransferQueue.onProgress(q, "a", 400).queue
        assertEquals(40, q.single().progressPercent)
        q = TransferQueue.onProgress(q, "a", 300).queue
        assertEquals(400, q.single().bytesTransferred)
        assertEquals("invalid_state", TransferQueue.onCompleted(q, "a").rejected)
        q = TransferQueue.onVerifying(q, "a").queue
        // Pausing is refused once verification has begun (the commit phase must not be interrupted).
        assertEquals("not_pausable", TransferQueue.pause(q, "a").rejected)
        q = TransferQueue.onCommitting(q, "a").queue
        q = TransferQueue.onCompleted(q, "a").queue
        assertEquals(TransferState.COMPLETED, q.single().state)
        assertEquals(1000, q.single().bytesTransferred)
        assertTrue(q.single().isTerminal)
    }

    @Test
    fun cancelDuringVerifyingOrCommittingPreventsCommit() {
        var q = TransferQueue.start(listOf(item("a")), "a").queue
        q = TransferQueue.onProgress(q, "a", 1000).queue
        q = TransferQueue.onVerifying(q, "a").queue
        q = TransferQueue.cancel(q, "a").queue
        assertEquals(TransferState.CANCELLED, q.single().state)
        // Commit after cancellation is rejected: a destination is never written.
        assertEquals("invalid_state", TransferQueue.onCommitting(q, "a").rejected)
        assertEquals("invalid_state", TransferQueue.onCompleted(q, "a").rejected)
        assertEquals(TransferState.CANCELLED, q.single().state)
    }

    @Test
    fun cancelWithBytesRequiresHostAbortForUploadsOnly() {
        var up = TransferQueue.start(listOf(item("a", TransferDirection.UPLOAD)), "a").queue
        up = TransferQueue.onProgress(up, "a", 100).queue
        up = TransferQueue.cancel(up, "a").queue
        assertTrue(TransferQueue.requiresHostAbort(up.single()))
        var down = TransferQueue.start(listOf(item("b", TransferDirection.DOWNLOAD)), "b").queue
        down = TransferQueue.onProgress(down, "b", 100).queue
        down = TransferQueue.cancel(down, "b").queue
        assertFalse(TransferQueue.requiresHostAbort(down.single()))
        // Cancel before any bytes do not need a host abort.
        val zero = TransferQueue.start(listOf(item("c")), "c").queue.let { TransferQueue.cancel(it, "c").queue }
        assertFalse(TransferQueue.requiresHostAbort(zero.single()))
    }

    @Test
    fun conflictNeverOverwritesAndRequiresRenameSkipOrCancel() {
        val q0 = TransferQueue.start(listOf(item("a")), "a").queue
        val conflict = TransferQueue.onFailed(q0, "a", TransferError.CONFLICT_DESTINATION_EXISTS).queue
        assertTrue(conflict.single().conflict)
        assertEquals(TransferState.FAILED, conflict.single().state)
        assertEquals("conflict_requires_choice", TransferQueue.retry(conflict, "a").rejected)
        assertEquals("invalid_name", TransferQueue.resolveConflict(conflict, "a", ConflictChoice.RENAME, "../evil").rejected)
        assertEquals("invalid_name", TransferQueue.resolveConflict(conflict, "a", ConflictChoice.RENAME, "a/b").rejected)
        assertEquals("invalid_name", TransferQueue.resolveConflict(conflict, "a", ConflictChoice.RENAME, ".ownmesh-part-123").rejected)
        val renamed = TransferQueue.resolveConflict(conflict, "a", ConflictChoice.RENAME, "report (1).bin")
        assertNull(renamed.rejected)
        assertEquals("report (1).bin", renamed.item?.displayName)
        assertEquals(TransferState.QUEUED, renamed.item?.state)
        assertFalse(renamed.item!!.conflict)
        val skipped = TransferQueue.resolveConflict(conflict, "a", ConflictChoice.SKIP).queue
        assertEquals(TransferState.CANCELLED, skipped.single().state)
        val cancelled = TransferQueue.resolveConflict(conflict, "a", ConflictChoice.CANCEL).queue
        assertEquals(TransferState.CANCELLED, cancelled.single().state)
    }

    @Test
    fun retryableNetworkFailureBecomesResumableAndNonRetryableStaysFailed() {
        var q = TransferQueue.start(listOf(item("a")), "a").queue
        q = TransferQueue.onProgress(q, "a", 250).queue
        q = TransferQueue.onFailed(q, "a", TransferError.NETWORK).queue
        assertEquals(TransferState.RESUMABLE, q.single().state)
        assertEquals(250, q.single().bytesTransferred)
        q = TransferQueue.resume(q, "a").queue
        assertEquals(TransferState.QUEUED, q.single().state)

        var denied = TransferQueue.start(listOf(item("b")), "b").queue
        denied = TransferQueue.onFailed(denied, "b", TransferError.PERMISSION_DENIED).queue
        assertEquals(TransferState.FAILED, denied.single().state)
        assertEquals("not_retryable", TransferQueue.retry(denied, "b").rejected)

        var native = TransferQueue.start(listOf(item("c")), "c").queue
        native = TransferQueue.onFailed(native, "c", TransferError.NATIVE_UNAVAILABLE).queue
        assertEquals(TransferState.FAILED, native.single().state)
        assertEquals("not_retryable", TransferQueue.retry(native, "c").rejected)
    }

    @Test
    fun backgroundPausesRunningTransfersAfterCurrentChunk() {
        val q = TransferQueue.start(listOf(item("a"), item("b")), "a").queue
        assertEquals(TransferState.QUEUED, q[1].state)
        val paused = TransferQueue.pauseForBackground(q)
        assertEquals(TransferState.PAUSED, paused[0].state)
        assertTrue(paused[0].pausedByBackground)
        assertEquals(TransferState.QUEUED, paused[1].state)
        val resumed = TransferQueue.resume(paused, "a").queue
        assertEquals(TransferState.QUEUED, resumed[0].state)
        assertFalse(resumed[0].pausedByBackground)
    }

    @Test
    fun lostGrantEntersNeedsReselectAndReselectRulesAreHonest() {
        var q = TransferQueue.start(listOf(item("a")), "a").queue
        q = TransferQueue.onProgress(q, "a", 500).queue
        q = TransferQueue.markNeedsReselect(q, "a").queue
        assertEquals(TransferState.NEEDS_RESELECT, q.single().state)
        assertEquals(TransferError.LOCAL_GRANT_LOST, q.single().error)
        // Wrong/mismatched selection restarts from zero, never resumes silently.
        val wrong = TransferQueue.applyReselect(q, "a", TransferQueue.reselectOutcome(false, true, true, true)).queue
        assertEquals(TransferState.QUEUED, wrong.single().state)
        assertEquals(0, wrong.single().bytesTransferred)
        assertNull(wrong.single().resumedFromPercent)
        val prefix = TransferQueue.applyReselect(q, "a", TransferQueue.reselectOutcome(true, true, false, true)).queue
        assertEquals(0, prefix.single().bytesTransferred)
        assertEquals(TransferState.QUEUED, prefix.single().state)
        // Host transfer expired: prompt Restart, not resume.
        val expired = TransferQueue.applyReselect(q, "a", TransferQueue.reselectOutcome(true, true, true, false)).queue
        assertEquals(TransferState.FAILED, expired.single().state)
        assertEquals(TransferError.HOST_TRANSFER_EXPIRED, expired.single().error)
        // Mismatched host response fails closed.
        val closed = TransferQueue.applyReselect(q, "a", TransferQueue.reselectOutcome(true, true, true, true, hostResponseConsistent = false)).queue
        assertEquals(TransferState.FAILED, closed.single().state)
        assertEquals(TransferError.RESUME_REJECTED, closed.single().error)
        // All checks pass -> resumes from the committed prefix.
        val resumed = TransferQueue.applyReselect(q, "a", TransferQueue.reselectOutcome(true, true, true, true)).queue
        assertEquals(TransferState.QUEUED, resumed.single().state)
        assertEquals(50, resumed.single().resumedFromPercent)
        assertEquals(500, resumed.single().bytesTransferred)
        assertEquals(ReselectOutcome.HOST_EXPIRED_RESTART, TransferQueue.reselectOutcome(true, true, true, false))
    }

    @Test
    fun destinationNameValidationAndRatePresets() {
        assertNull(TransferQueue.validateNewName("report.pdf"))
        assertEquals("empty_name", TransferQueue.validateNewName("   "))
        assertEquals("invalid_name", TransferQueue.validateNewName(".."))
        assertEquals("invalid_name", TransferQueue.validateNewName("a\\b"))
        assertEquals("invalid_name", TransferQueue.validateNewName("bad\u0007name"))
        assertEquals("reserved_name", TransferQueue.validateNewName(".ownmesh-dl-abc"))
        assertEquals("reserved_name", TransferQueue.validateNewName(".ownmesh-trash-xyz"))
        assertEquals(listOf(0L, 262144L, 1048576L, 4194304L, 10485760L), TransferQueue.RATE_PRESETS)
        val limited = TransferQueue.setRateLimit(listOf(item("a")), "a", 1_048_576).queue
        assertEquals(1_048_576L, limited.single().rateLimitBytesPerSecond)
    }

    @Test
    fun transferErrorFromCodeMapsCanonicalHostErrors() {
        assertEquals(TransferError.CONFLICT_DESTINATION_EXISTS, TransferError.fromCode("destination_exists"))
        assertEquals(TransferError.BINDING_MISMATCH, TransferError.fromCode("unauthorized_binding"))
        assertEquals(TransferError.HOST_TRANSFER_EXPIRED, TransferError.fromCode("transfer_not_found"))
        assertEquals(TransferError.PREFIX_MISMATCH, TransferError.fromCode("prefix_mismatch"))
        assertEquals(TransferError.SOURCE_CHANGED, TransferError.fromCode("source_changed"))
        assertEquals(TransferError.INTEGRITY, TransferError.fromCode("digest_mismatch"))
        assertEquals(TransferError.NOT_CONFIGURED, TransferError.fromCode("not_configured"))
        assertEquals(TransferError.NATIVE_UNAVAILABLE, TransferError.fromCode("native_unavailable"))
        assertFalse(TransferError.NOT_CONFIGURED.retryable)
        assertFalse(TransferError.SOURCE_CHANGED.retryable)
        assertFalse(TransferError.BINDING_MISMATCH.retryable)
        assertFalse(TransferError.PREFIX_MISMATCH.retryable)
        assertFalse(TransferError.HOST_TRANSFER_EXPIRED.retryable)
        assertFalse(TransferError.CONFLICT_DESTINATION_EXISTS.retryable)
        assertTrue(TransferError.INTEGRITY.retryable)
    }
}
