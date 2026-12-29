// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.os.RemoteException
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import android.os.Binder
import android.os.Process
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import test.ownmesh.app.data.api.SubscriptionFetchOutcome
import test.ownmesh.app.data.store.FetchPurpose
import test.ownmesh.app.data.store.FetchStatus
import test.ownmesh.app.data.store.FetchTicket
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.ProfileMailbox
import test.ownmesh.app.data.store.newRevision
import test.ownmesh.app.data.store.DirectoryRawFileStore
import test.ownmesh.app.data.store.RawFileStore
import java.io.File
import kotlin.coroutines.resume

/** UI-process boundary to the VPN service in `:vpn` (docs/design/09 §4.3). */
interface VpnController {
    val snapshot: StateFlow<VpnSnapshot>
    val binding: StateFlow<Boolean>
    fun uiState(nowMs: Long = System.currentTimeMillis()): VpnUiState
    suspend fun refreshSnapshot()
    suspend fun connect(userInitiated: Boolean = true): Boolean
    suspend fun setExit(enabled: Boolean, revision: Long): Boolean
    suspend fun disconnect()
    suspend fun fetchSubscriptionProtected(record: OnboardingRecord, purpose: FetchPurpose): SubscriptionFetchOutcome
    fun close()
}

/**
 * Bound controller over the AIDL [IVpnService]. The UI binds on demand, receives one-way state
 * callbacks and also reads the persisted non-secret snapshot so status survives binding gaps
 * (a stale snapshot or lost binding reports "unknown", never "connected").
 */
internal class ServiceVpnController(
    context: Context,
    rawStore: RawFileStore = DirectoryRawFileStore(File(context.applicationContext.filesDir, "state")),
    private val mailbox: ProfileMailbox,
    private val currentRevision: () -> Long,
) : VpnController {
    private val appContext = context.applicationContext
    private val bindLock = Mutex()
    private val _snapshot = MutableStateFlow(VpnSnapshot.parse(rawStore.readText(OwnMeshVpnService.SNAPSHOT_FILE)) ?: VpnSnapshot.idle())
    private val _binding = MutableStateFlow(false)
    override val snapshot: StateFlow<VpnSnapshot> = _snapshot.asStateFlow()
    override val binding: StateFlow<Boolean> = _binding.asStateFlow()

    @Volatile
    private var service: IVpnService? = null
    @Volatile
    private var pendingResume: ((Boolean) -> Unit)? = null

    @Volatile
    private var listener: IVpnStateListener? = null

    private fun newListener() = object : IVpnStateListener.Stub() {
        override fun onSnapshot(fields: LongArray?) {
            VpnWire.checkUid(Binder.getCallingUid(), Process.myUid())
            if (listener === this && _binding.value) VpnWire.decode(fields)?.let { _snapshot.value = it }
        }
    }

    private fun invalidateBinding() {
        _binding.value = false
        listener = null
        service = null
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val stub = IVpnService.Stub.asInterface(binder)
            invalidateBinding()
            try {
                val callback = newListener()
                stub.registerListener(callback)
                val initial = checkNotNull(VpnWire.decode(stub.snapshot))
                _snapshot.value = initial
                service = stub
                listener = callback
                _binding.value = true
            } catch (_: Exception) {
                invalidateBinding()
            }
            pendingResume?.invoke(service != null)
            pendingResume = null
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            invalidateBinding()
        }

        override fun onBindingDied(name: ComponentName?) {
            invalidateBinding()
        }
    }

    override fun uiState(nowMs: Long): VpnUiState = VpnUiState(_snapshot.value, _binding.value, nowMs)

    private suspend fun ensureBound(): Boolean = bindLock.withLock { bindServiceOnce() }

    /** Reattach after a UI restart and ask the service, without starting or reconnecting a VPN. */
    override suspend fun refreshSnapshot() {
        val saved = _snapshot.value
        if (!saved.isRunning && saved.state != VpnSnapshot.PREPARING && saved.state != VpnSnapshot.CONNECTING) return
        if (!ensureBound()) return
        val remote = service ?: return
        val previous = _snapshot.value
        if (!previous.isRunning) return
        val current = withContext(Dispatchers.IO) {
            runCatching { VpnWire.decode(remote.snapshot) }.getOrNull()
        } ?: return
        // A disconnect or a newer callback wins while the synchronous Binder read is outstanding.
        if (service === remote && _binding.value) _snapshot.compareAndSet(previous, current)
    }

    private suspend fun bindServiceOnce(): Boolean {
        if (service != null) return true
        val bound = withTimeoutOrNull(BIND_TIMEOUT_MS) {
            suspendCancellableCoroutine { cont ->
                pendingResume = { ok -> if (cont.isActive) cont.resume(ok) }
                val ok = try {
                    appContext.bindService(
                        Intent(appContext, OwnMeshVpnService::class.java),
                        connection,
                        Context.BIND_AUTO_CREATE,
                    )
                } catch (e: Exception) {
                    false
                }
                if (!ok) {
                    pendingResume = null
                    if (cont.isActive) cont.resume(false)
                }
            }
        }
        return bound == true && service != null
    }

    override suspend fun connect(userInitiated: Boolean): Boolean {
        val revision = currentRevision()
        if (revision <= 0L) return false
        // Start the foreground service first (foreground UI path or system always-on path),
        // then issue the bound connect call. The service never reports connected without the kernel.
        try {
            ContextCompat.startForegroundService(appContext, Intent(appContext, OwnMeshVpnService::class.java))
        } catch (e: Exception) {
            return false
        }
        if (!ensureBound()) return false
        return try {
            if (revision != currentRevision()) return false
            service?.connect(userInitiated, revision) == true
        } catch (_: Exception) {
            invalidateBinding()
            false
        }
    }

    /** A mode change is never queued across a rebind or enrollment change. */
    override suspend fun setExit(enabled: Boolean, revision: Long): Boolean {
        val active = service ?: return false
        if (revision <= 0 || revision != currentRevision() || !uiState().isFinalRunning) return false
        return try {
            active.setExit(enabled, revision)
        } catch (_: RemoteException) {
            if (active === service) invalidateBinding()
            false
        }
    }

    override suspend fun disconnect() {
        if (!ensureBound()) return
        try {
            service?.disconnect()
        } catch (_: Exception) {
            invalidateBinding()
        }
    }

    override suspend fun fetchSubscriptionProtected(
        record: OnboardingRecord,
        purpose: FetchPurpose,
    ): SubscriptionFetchOutcome {
        if (record.revision != currentRevision() || !purpose.accepts(record)) return FetchStatus.STALE.outcome()
        if (!ensureBound()) return FetchStatus.PROTECT_FAILED.outcome()
        val remote = service ?: return FetchStatus.PROTECT_FAILED.outcome()
        val ticket = FetchTicket(purpose, record.revision, newRevision())
        // Both the blocking Binder call and decryption stay off the UI thread.
        return withContext(Dispatchers.IO) {
            try {
                val code = remote.requestProfile(purpose.wire, ticket.revision, ticket.requestId)
                val status = FetchStatus.entries.firstOrNull { it.wire == code } ?: FetchStatus.INVALID
                if (status != FetchStatus.STAGED) return@withContext status.outcome()
                val result = runCatching { mailbox.readCandidate(ticket, record) }
                // Consume even malformed offers. Losing the binding invalidates the result.
                val accepted = remote.finishProfile(ticket.revision, ticket.requestId)
                if (!accepted || service !== remote || currentRevision() != ticket.revision) FetchStatus.STALE.outcome()
                else result.getOrThrow() ?: FetchStatus.INVALID.outcome()
            } catch (_: RemoteException) {
                FetchStatus.PROTECT_FAILED.outcome()
            } catch (_: Exception) {
                FetchStatus.LOCKED.outcome()
            }
        }
    }

    override fun close() {
        pendingResume = null
        val boundService = service
        if (boundService != null) {
            listener?.let { callback -> runCatching { boundService.unregisterListener(callback) } }
            runCatching { appContext.unbindService(connection) }
        }
        invalidateBinding()
    }

    companion object {
        private const val BIND_TIMEOUT_MS = 5_000L
    }
}
