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
import kotlinx.serialization.json.JsonObject
import test.ownmesh.app.data.api.ApiJson
import test.ownmesh.app.data.api.SubscriptionFetchOutcome
import test.ownmesh.app.data.api.bool
import test.ownmesh.app.data.api.int
import test.ownmesh.app.data.api.str
import test.ownmesh.app.data.store.DirectoryRawFileStore
import test.ownmesh.app.data.store.RawFileStore
import test.ownmesh.app.domain.TransportError
import java.io.File
import kotlin.coroutines.resume

/** UI-process boundary to the VPN service in `:vpn` (docs/design/09 §4.3). */
interface VpnController {
    val snapshot: StateFlow<VpnSnapshot>
    val binding: StateFlow<Boolean>
    fun uiState(nowMs: Long = System.currentTimeMillis()): VpnUiState
    suspend fun connect(userInitiated: Boolean = true): Boolean
    suspend fun disconnect()
    suspend fun refreshProfile()
    suspend fun fetchSubscriptionProtected(url: String, bootstrapHeader: String?, etag: String?): SubscriptionFetchOutcome
    fun close()
}

/**
 * Bound controller over the AIDL [IVpnService]. The UI binds on demand, receives one-way state
 * callbacks and also reads the persisted non-secret snapshot so status survives binding gaps
 * (a stale snapshot or lost binding reports "unknown", never "connected").
 */
class ServiceVpnController(
    context: Context,
    private val rawStore: RawFileStore = DirectoryRawFileStore(File(context.applicationContext.filesDir, "state")),
) : VpnController {
    private val appContext = context.applicationContext
    private val _snapshot = MutableStateFlow(VpnSnapshot.parse(rawStore.readText(OwnMeshVpnService.SNAPSHOT_FILE)) ?: VpnSnapshot.idle())
    private val _binding = MutableStateFlow(false)
    override val snapshot: StateFlow<VpnSnapshot> = _snapshot.asStateFlow()
    override val binding: StateFlow<Boolean> = _binding.asStateFlow()

    @Volatile
    private var service: IVpnService? = null
    @Volatile
    private var pendingResume: ((Boolean) -> Unit)? = null

    private val listener = object : IVpnStateListener.Stub() {
        override fun onSnapshot(snapshotJson: String?) {
            VpnSnapshot.parse(snapshotJson)?.let { _snapshot.value = it }
        }
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val stub = IVpnService.Stub.asInterface(binder)
            service = stub
            _binding.value = true
            try {
                stub.registerListener(listener)
                VpnSnapshot.parse(stub.snapshot)?.let { _snapshot.value = it }
            } catch (e: RemoteException) {
                service = null
                _binding.value = false
            }
            pendingResume?.invoke(service != null)
            pendingResume = null
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
            _binding.value = false
        }

        override fun onBindingDied(name: ComponentName?) {
            service = null
            _binding.value = false
        }
    }

    override fun uiState(nowMs: Long): VpnUiState = VpnUiState(_snapshot.value, _binding.value, nowMs)

    private suspend fun ensureBound(): Boolean {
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
        // Start the foreground service first (foreground UI path or system always-on path),
        // then issue the bound connect call. The service never reports connected without the kernel.
        try {
            ContextCompat.startForegroundService(appContext, Intent(appContext, OwnMeshVpnService::class.java))
        } catch (e: Exception) {
            return false
        }
        if (!ensureBound()) return false
        return try {
            service?.connect(userInitiated)
            true
        } catch (e: RemoteException) {
            _binding.value = false
            service = null
            false
        }
    }

    override suspend fun disconnect() {
        if (!ensureBound()) return
        try {
            service?.disconnect()
        } catch (e: RemoteException) {
            _binding.value = false
            service = null
        }
    }

    override suspend fun refreshProfile() {
        if (!ensureBound()) return
        try {
            service?.refreshProfile()
        } catch (e: RemoteException) {
            _binding.value = false
            service = null
        }
    }

    override suspend fun fetchSubscriptionProtected(url: String, bootstrapHeader: String?, etag: String?): SubscriptionFetchOutcome {
        if (!ensureBound()) return SubscriptionFetchOutcome.Failed("errors.networkUnreachable", TransportError.PROTECT_UNAVAILABLE)
        val text = try {
            service?.fetchSubscription(url, bootstrapHeader, etag)
        } catch (e: RemoteException) {
            _binding.value = false
            service = null
            null
        } ?: return SubscriptionFetchOutcome.Failed("errors.networkUnreachable", TransportError.PROTECT_UNAVAILABLE)
        return parseFetchResult(text)
    }

    override fun close() {
        pendingResume = null
        val boundService = service
        if (boundService != null) {
            runCatching { boundService.unregisterListener(listener) }
            runCatching { appContext.unbindService(connection) }
        }
        service = null
        _binding.value = false
    }

    private fun parseFetchResult(text: String): SubscriptionFetchOutcome {
        val obj = try {
            ApiJson.json.parseToJsonElement(text) as? JsonObject
        } catch (e: Exception) {
            null
        } ?: return SubscriptionFetchOutcome.Failed("errors.invalidResponse", TransportError.INVALID_RESPONSE)
        return when (obj.str("status")) {
            "ok" -> SubscriptionFetchOutcome.Ok(obj.str("body") ?: "", obj.str("etag"))
            "not_modified" -> SubscriptionFetchOutcome.NotModified
            "unavailable" -> SubscriptionFetchOutcome.Unavailable
            "consumed" -> SubscriptionFetchOutcome.BootstrapConsumed
            "rejected" -> SubscriptionFetchOutcome.BootstrapRejected(obj.str("code") ?: "bootstrap_invalid")
            "rate_limited" -> SubscriptionFetchOutcome.RateLimited(obj.int("retry_after"))
            else -> SubscriptionFetchOutcome.Failed(obj.str("error_key") ?: "errors.networkUnreachable", TransportError.NETWORK)
        }
    }

    companion object {
        private const val BIND_TIMEOUT_MS = 5_000L
    }
}
