// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.util.concurrent.atomic.AtomicBoolean

/**
 * Non-secret identity of one confirmed device write. Only the exact same session, operation,
 * target and request fields share an Idempotency-Key; changing a draft, action or target is a
 * new intent and receives a new key.
 */
internal data class DeviceWriteIntentId(
    val operation: String,
    val target: String? = null,
    val action: DeviceAction? = null,
    val fields: Map<String, String> = emptyMap(),
) {
    fun canonical(): String = buildString {
        appendPart(operation)
        appendPart(target ?: "")
        appendPart(action?.wire ?: "")
        appendPart(fields.size.toString())
        for (key in fields.keys.sorted()) {
            appendPart(key)
            appendPart(fields.getValue(key))
        }
    }

    private fun StringBuilder.appendPart(value: String) {
        append(value.length).append(':').append(value).append('|')
    }
}

/** Opaque token for one signed-in admin session; requests captured under another token are inert. */
internal class DeviceWriteScope internal constructor(
    private val ledger: DeviceIntentLedger,
    internal val epoch: Long,
)

/**
 * Session-scoped ledger of unresolved device write intents. It stores only non-secret intent
 * identities and Idempotency-Keys in memory. A definite outcome releases the intent, while an
 * uncertain outcome keeps the key so the next attempt replays the identical request instead of
 * creating a duplicate side effect. Switching sessions drops every key and invalidates handles.
 */
internal class DeviceIntentLedger(
    private val generateKey: () -> String = Ids::idempotencyKey,
) {
    private val lock = Any()
    private var epoch = 0L
    private val entries = LinkedHashMap<String, Entry>()

    internal class Entry(val identity: String, val key: String) {
        @Volatile
        var active: Boolean = true
    }

    fun beginSession(): DeviceWriteScope = synchronized(lock) {
        epoch++
        entries.values.forEach { it.active = false }
        entries.clear()
        DeviceWriteScope(this, epoch)
    }

    fun endSession() {
        synchronized(lock) {
            epoch++
            entries.values.forEach { it.active = false }
            entries.clear()
        }
    }

    fun isCurrent(scope: DeviceWriteScope): Boolean = synchronized(lock) { scope.epoch == epoch }

    internal fun size(): Int = synchronized(lock) { entries.size }

    fun <T> intent(
        scope: DeviceWriteScope?,
        id: DeviceWriteIntentId,
        send: suspend (String) -> T,
    ): DeviceIntent<T>? {
        val active = scope ?: return null
        val identity = id.canonical()
        val entry = synchronized(lock) {
            if (active.epoch != epoch) return null
            entries[identity]?.takeIf { it.active }
                ?: Entry(identity, generateKey()).also { entries[identity] = it }
        }
        return DeviceIntent(this, active, entry, send)
    }

    internal fun isBound(scope: DeviceWriteScope, entry: Entry): Boolean = synchronized(lock) {
        scope.epoch == epoch && entry.active && entries[entry.identity] === entry
    }

    /** Atomic settlement: only one handle for an unresolved intent can close it. */
    internal fun release(scope: DeviceWriteScope, entry: Entry): Boolean = synchronized(lock) {
        if (scope.epoch != epoch || !entry.active || entries[entry.identity] !== entry) {
            false
        } else {
            entries.remove(entry.identity)
            entry.active = false
            true
        }
    }
}

/** One handle to a confirmed device write; reuse across step-up or uncertain-result retries. */
internal class DeviceIntent<T> internal constructor(
    private val ledger: DeviceIntentLedger,
    private val scope: DeviceWriteScope,
    private val entry: DeviceIntentLedger.Entry,
    private val send: suspend (String) -> T,
) {
    val key: String = entry.key
    private val stepUpRetryScheduled = AtomicBoolean(false)
    private val settled = AtomicBoolean(false)

    fun isActive(): Boolean = !settled.get() && ledger.isBound(scope, entry)

    /** True while the originating session is still signed in, even after this intent settles. */
    fun scopeStillCurrent(): Boolean = ledger.isCurrent(scope)

    suspend fun submit(): T {
        if (!isActive()) throw DeviceIntentCancelledException()
        return send(key)
    }

    /** At most one explicit retry after a successful step-up, and only for the same session. */
    fun afterStepUp(resume: (DeviceIntent<T>) -> Unit): (suspend () -> Unit)? {
        if (!isActive() || stepUpRetryScheduled.get()) return null
        return {
            if (isActive() && stepUpRetryScheduled.compareAndSet(false, true)) resume(this)
        }
    }

    /** Accept a successful response; returns false for a late response from a previous session. */
    fun complete(): Boolean {
        if (settled.get()) return false
        if (!ledger.release(scope, entry)) return false
        settled.set(true)
        return true
    }

    /** Apply failure retention; returns false when the response belongs to a stale session. */
    fun fail(error: ApiException?): Boolean {
        if (settled.get() || !ledger.isBound(scope, entry)) return false
        if (DeviceWriteRetry.keepKey(error)) return true
        if (!ledger.release(scope, entry)) return false
        settled.set(true)
        return true
    }
}

internal class DeviceIntentCancelledException : Exception("device write intent cancelled")

/** Backend idempotency semantics for deciding whether the same key stays bound to the intent. */
internal object DeviceWriteRetry {
    fun keepKey(error: ApiException?): Boolean {
        if (error == null) return true
        val problem = error.problem
        if (problem != null) {
            return when {
                // Fresh check happens before the idempotency reservation is claimed.
                problem.code == "fresh_login_required" -> true
                problem.code == "idempotency_in_progress" -> true
                problem.status == 408 || problem.status == 429 -> true
                problem.status >= 500 -> true
                else -> false
            }
        }
        // Transport failures leave the server outcome unknown; only a same-key retry is safe.
        return error.transport != null
    }

    /** 409/412/404 and state conflicts tell the client to re-read before another action. */
    fun refreshAfterFailure(error: ApiException?): Boolean {
        val problem = error?.problem ?: return false
        return problem.code == "idempotency_conflict" ||
            problem.code == "precondition_failed" ||
            problem.code == "device_state_invalid" ||
            problem.status == 404
    }
}
