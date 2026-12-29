// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Binder
import android.os.Process
import android.os.SystemClock
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import test.ownmesh.app.MainActivity
import test.ownmesh.app.R
import test.ownmesh.app.data.api.PortalFetcher
import test.ownmesh.app.data.api.physicalNetwork
import test.ownmesh.app.data.api.physicalPortalNetwork
import test.ownmesh.app.data.store.FetchPurpose
import test.ownmesh.app.data.store.FetchStatus
import test.ownmesh.app.data.store.FetchTicket
import test.ownmesh.app.data.store.ProfileMailbox
import test.ownmesh.app.data.store.ProtectedProfileExchange
import test.ownmesh.app.data.secure.AndroidKeystoreFileCipher
import test.ownmesh.app.data.secure.EncryptedFileStore
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.data.store.DirectoryRawFileStore
import test.ownmesh.app.data.store.EncryptedProfileRepository
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.ProfileRepository
import test.ownmesh.app.data.store.RawFileStore
import test.ownmesh.app.data.store.StoredProfileSlot
import test.ownmesh.app.domain.Ip
import test.ownmesh.app.domain.ProfileContext
import test.ownmesh.app.domain.ProfilePhase
import test.ownmesh.app.domain.ProfileValidation
import test.ownmesh.app.domain.ProfileValidator
import test.ownmesh.app.domain.ValidatedProfile
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Applies the same effective TUN plan to Android in production and in the offline probe. */
internal fun VpnService.Builder.applyTun(validated: ValidatedProfile, config: KernelProfile) = apply {
    setMtu(validated.mtu)
    setBlocking(false)
    for (cidr in validated.tunAddresses) {
        val address = requireNotNull(Ip.parseCidr(cidr))
        addAddress(Ip.format(address.bytes), address.prefix)
    }
    // Android blocks a missing family by default. Keep physical IPv6 for a split tunnel only.
    if (config.allowPhysicalIpv6) allowFamily(OsConstants.AF_INET6)
    if (validated.phase == ProfilePhase.FINAL) {
        for (cidr in config.routes) {
            val route = requireNotNull(Ip.parseCidr(cidr))
            addRoute(Ip.format(route.bytes), route.prefix)
        }
        for (dns in validated.dnsServers) addDnsServer(Ip.format(requireNotNull(Ip.parseAddress(dns))))
    }
}

/**
 * OwnMesh VpnService in its own `:vpn` process (docs/design/09 §4.3, §5.2-§5.3).
 *
 * What is real in this snapshot:
 *  - single VpnService, non-exported, BIND_VPN_SERVICE, foregroundServiceType="specialUse",
 *    the only foreground service;
 *  - foreground notification channels (vpn_status low/ongoing, vpn_alerts default);
 *  - encrypted profile store read + phase-specific re-validation in `:vpn`;
 *  - VpnService.Builder populated only from a validated profile (TUN addresses, routes, DNS,
 *    MTU, metered flag, session), `establish()` result checked, `onRevoke` teardown;
 *  - protected physical-network fetch (`VpnService.protect`) for subscription refreshes;
 *  - honest failure when the libbox kernel is unavailable: no TUN is opened and the state
 *    becomes FAILED(libbox_not_linked) — it NEVER reports CONNECTED without the kernel.
 */
class OwnMeshVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + engineDispatcher)
    private val listeners = CopyOnWriteArrayList<IVpnStateListener>()

    private val profileRepository: ProfileRepository by lazy {
        EncryptedProfileRepository(EncryptedFileStore(File(filesDir, "secrets"), AndroidKeystoreFileCipher()))
    }
    private val snapshotStore: RawFileStore by lazy { DirectoryRawFileStore(File(filesDir, "state")) }

    @Volatile
    private var snapshot: VpnSnapshot = VpnSnapshot.idle()

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    private val connecting = AtomicBoolean()
    private val generation = AtomicLong()
    @Volatile private var connectedGeneration = 0L
    @Volatile private var destroyed = false
    private val engine by lazy { createVpnEngine(this) }
    private val mailbox by lazy { ProfileMailbox(filesDir) }
    private val exchange by lazy {
        ProtectedProfileExchange(profileRepository, mailbox, { if (destroyed) -1L else generation.get() }, SystemClock::elapsedRealtime) {
            disconnectInternal("subscription_revoked", broadcastAlert = false)
        }
    }
    private var activeRevision = 0L
    private var activeTunnelKey: String? = null

    private fun checkCaller() = VpnWire.checkUid(Binder.getCallingUid(), Process.myUid())

    private val binder = object : IVpnService.Stub() {
        override fun getSnapshot(): LongArray {
            checkCaller()
            val current = this@OwnMeshVpnService.snapshot
            val validTun = !destroyed && connectedGeneration == generation.get() &&
                runCatching { tunInterface?.fileDescriptor?.valid() == true }.getOrDefault(false)
            return VpnWire.encode(current.sampled(System.currentTimeMillis(), validTun))
        }

        override fun connect(userInitiated: Boolean, revision: Long): Boolean {
            checkCaller()
            if (revision <= 0 || destroyed) return false
            ensureForeground(getString(R.string.vpn_notification_preparing))
            return startConnect(userInitiated, expected = revision)
        }

        override fun setExit(enabled: Boolean, revision: Long): Boolean {
            checkCaller()
            val live = this@OwnMeshVpnService.snapshot
            if (revision <= 0 || live.state != VpnSnapshot.CONNECTED || live.phase != "final" ||
                !live.egressAvailable || live.overlayOnly != enabled || connectedGeneration != generation.get()
            ) return false
            return startConnect(userInitiated = true, expected = revision, useExit = enabled)
        }

        override fun disconnect() {
            checkCaller()
            disconnectInternal(VpnSnapshot.REASON_USER_DISCONNECT, broadcastAlert = false)
        }

        override fun registerListener(listener: IVpnStateListener?) {
            checkCaller()
            if (listener == null) return
            listeners.addIfAbsent(listener)
            runCatching { listener.onSnapshot(VpnWire.encode(this@OwnMeshVpnService.snapshot)) }
        }

        override fun unregisterListener(listener: IVpnStateListener?) {
            checkCaller()
            if (listener != null) listeners.remove(listener)
        }

        override fun requestProfile(purpose: Int, revision: Long, requestId: Long): Int {
            checkCaller()
            val kind = FetchPurpose.entries.firstOrNull { it.wire == purpose } ?: return FetchStatus.INVALID.wire
            synchronized(writer) {
                if (destroyed || fetchBusy) return FetchStatus.BUSY.wire
                fetchBusy = true
            }
            return try {
                val fetcher = PortalFetcher { physicalPortalNetwork(this@OwnMeshVpnService, ::protectSocket) }
                exchange.request(FetchTicket(kind, revision, requestId)) { url, bootstrap, etag ->
                    runBlocking(Dispatchers.IO) { fetcher.fetchSubscription(url, bootstrap, etag) }
                }.also { status ->
                    if (status == FetchStatus.STAGED) scope.launch {
                        delay(ProtectedProfileExchange.LEASE_MS)
                        clearExpired()
                    }
                }.wire
            } catch (_: Exception) {
                FetchStatus.LOCKED.wire
            } finally {
                synchronized(writer) { fetchBusy = false }
            }
        }

        override fun finishProfile(revision: Long, requestId: Long): Boolean {
            checkCaller()
            return synchronized(writer) {
                !destroyed && !fetchBusy && exchange.finish(revision, requestId)
            }
        }
    }

    private fun clearExpired() = synchronized(writer) {
        try {
            if (!destroyed && !fetchBusy) exchange.clearExpired()
        } catch (_: StorageUnavailableException) {
            // A leftover offer has no live lease and the next request retries cleanup.
        }
    }

    private fun protectSocket(socket: java.net.Socket): Boolean = try {
        protect(socket)
    } catch (e: Exception) {
        false
    }

    override fun onCreate() {
        super.onCreate()
        createChannels()
        // No active native instance can survive death of the :vpn process.
        snapshot = VpnSnapshot.idle()
        scope.launch { clearExpired() }
    }

    // Android uses its own binder to deliver revocation. The app binds with
    // an explicit class intent without the platform service action.
    override fun onBind(intent: Intent?): IBinder? =
        if (intent?.action == SERVICE_INTERFACE) super.onBind(intent) else binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                disconnectInternal(VpnSnapshot.REASON_USER_DISCONNECT, broadcastAlert = false)
                return START_NOT_STICKY
            }
            SERVICE_INTERFACE -> {
                ensureForeground(getString(R.string.vpn_notification_preparing))
                if (!snapshot.isRunning) startConnect(userInitiated = false, alwaysOn = true)
            }
            else -> ensureForeground(getString(R.string.vpn_notification_preparing))
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        // Another VPN took over or the user revoked us in system settings: tear down, never fight.
        disconnectInternal(VpnSnapshot.REASON_REVOKED_BY_SYSTEM, broadcastAlert = true)
        super.onRevoke()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (!snapshot.isRunning && !connecting.get()) stopSelf()
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        destroyed = true
        generation.incrementAndGet()
        listeners.clear()
        // Never block the main or Binder thread waiting for native network teardown.
        scope.launch {
            releaseEngine()
            scope.cancel()
        }
        super.onDestroy()
    }

    private fun releaseEngine() {
        activeTunnelKey = null
        runCatching { engine.stop() }
        closeTun()
    }

    private fun startConnect(userInitiated: Boolean, expected: Long = 0, alwaysOn: Boolean = false, useExit: Boolean? = null): Boolean {
        if (destroyed || !connecting.compareAndSet(false, true)) return false
        val ticket = generation.incrementAndGet()
        scope.launch {
            try {
                if (ticket == generation.get()) connectInternal(userInitiated, ticket, expected, alwaysOn, useExit)
            } catch (_: StorageUnavailableException) {
                if (ticket == generation.get()) fail(VpnSnapshot.REASON_STORAGE_LOCKED, "errors.storageUnavailable", userInitiated)
            } catch (_: Exception) {
                if (ticket == generation.get()) fail("libbox_start_failed", "errors.vpnEngineUnavailable", userInitiated)
            } finally {
                connecting.set(false)
            }
        }
        return true
    }

    private fun connectInternal(userInitiated: Boolean, ticket: Long, expected: Long, alwaysOn: Boolean, useExit: Boolean?) {
        activeRevision = expected
        val record = profileRepository.load()
        if (ticket != generation.get()) return
        if (record == null || record.revokedOrDisabled || record.profilesPurged || record.needsNewBundle || mailbox.revoked(record)) {
            fail(VpnSnapshot.REASON_NO_CONFIRMED_PROFILE, "errors.noProfile", userInitiated)
            return
        }
        activeRevision = record.revision
        // The UI may ask to connect while rebinding after sleep. A plain connect
        // never changes the mode of a healthy final tunnel, including an active exit.
        val stale = !alwaysOn && record.revision != expected
        val now = System.currentTimeMillis()
        val live = if (stale && snapshot.isRunning && snapshot.profileRevision == record.revision) {
            // An old request must not disturb a newer activation of the current record.
            snapshot.copy(updatedAtMs = now)
        } else snapshot.reusedFinal(record, activeTunnelKey, useExit.takeUnless { stale }, now)
        if (live != null && connectedGeneration == ticket - 1 && tunInterface?.fileDescriptor?.valid() == true &&
            prepare(this) == null && current(record) && ticket == generation.get()
        ) {
            connectedGeneration = ticket
            publish(live)
            return
        }
        if (ticket != generation.get()) return
        if (stale) {
            fail("profile_changed", "errors.profileInvalid", userInitiated)
            return
        }
        publish(VpnSnapshot(
            state = VpnSnapshot.PREPARING,
            reason = "preparing_profile",
            profileRevision = activeRevision,
            updatedAtMs = System.currentTimeMillis(),
            userInitiated = userInitiated,
            engineVersion = engine.version(),
        ))
        val problem = activateProfile(record, alwaysOn, useExit == true) { slot, rollback, exit ->
            if (ticket != generation.get() || !current(record)) return@activateProfile changed()
            releaseEngine()
            activateSlot(record, slot, rollback, ticket, userInitiated, exit)
        }
        if (problem != null && ticket == generation.get()) fail(problem.reason, problem.key, userInitiated)
    }

    private fun current(record: OnboardingRecord) =
        !destroyed && profileRepository.load()?.revision == record.revision && !mailbox.revoked(record)

    private fun changed() = ActivationFailure("profile_changed", "errors.profileInvalid")

    private fun activateSlot(
        record: OnboardingRecord,
        slot: StoredProfileSlot,
        rollback: Boolean,
        ticket: Long,
        userInitiated: Boolean,
        useExit: Boolean,
    ): ActivationFailure? {
        val invalid = ActivationFailure(VpnSnapshot.REASON_PROFILE_INVALID, "errors.profileInvalid", allowRollback = true)
        val consent = ActivationFailure(VpnSnapshot.REASON_CONSENT_REQUIRED, "errors.vpnConsentRequired")
        val phase = ProfilePhase.fromWire(slot.phase) ?: return invalid
        val ctx = ProfileContext(
            binding = record.mobileBinding,
            deviceKind = record.deviceKindEnum,
            expectedPhase = phase,
            headscaleUrl = record.headscaleUrl,
            origin = record.origin,
            portalOrigin = record.portalOrigin,
            internalOrigin = record.internalOrigin,
            adoptedAddresses = record.adoptedAddresses,
            expectedStateDirectory = if (phase == ProfilePhase.FINAL) {
                (record.confirmed ?: record.previous)?.takeIf { it.phase == ProfilePhase.FINAL.wire }?.stateDirectory
            } else null,
        )
        val validated = when (val result = ProfileValidator.validate(slot.rawJson, ctx)) {
            is ProfileValidation.Valid -> result.profile
            is ProfileValidation.Invalid -> return invalid
        }

        if (!engine.isAvailable()) {
            return ActivationFailure(VpnSnapshot.REASON_LIBBOX_NOT_LINKED, "errors.vpnEngineUnavailable")
        }
        if (!record.isOverlay || record.instanceId.isBlank()) return invalid
        if (useExit && !validated.egressAvailable) return invalid
        val config = kernelProfile(
            slot.rawJson, record.instanceId, record.deviceId, noBackupFilesDir, validated,
            useExit = useExit, physicalDns = !useExit && phase == ProfilePhase.FINAL && hasPhysicalDns(),
        )
        if (!engine.accepts(config.json)) return invalid
        if (ticket != generation.get() || !current(record)) return changed()
        val tun = try {
            if (prepare(this) != null) return consent
            establishTun(validated, config)
        } catch (_: SecurityException) {
            return consent
        } catch (_: Exception) {
            null
        } ?: return ActivationFailure(VpnSnapshot.REASON_ESTABLISH_FAILED, "errors.vpnConflict", allowRollback = useExit)
        tunInterface = tun
        if (ticket != generation.get()) return changed()

        publish(
            VpnSnapshot(
                state = VpnSnapshot.CONNECTING,
                reason = "starting_engine",
                phase = phase.wire,
                egressAvailable = validated.egressAvailable,
                overlayOnly = !config.useExit,
                profileRevision = record.revision,
                updatedAtMs = System.currentTimeMillis(),
                userInitiated = userInitiated,
                engineVersion = engine.version(),
            ),
        )

        // Hand the TUN fd and validated profile to the kernel boundary. The engine borrows the
        // fd only for the start call; VpnService owns and closes the ParcelFileDescriptor.
        when (val start = engine.start(config.json, tun.fd) { fd -> protect(fd) }) {
            VpnEngineStart.Started -> {
                if (ticket != generation.get() || !current(record)) {
                    releaseEngine()
                    return changed()
                }
                connectedGeneration = ticket
                activeTunnelKey = record.tunnelKey(slot)
                publish(
                    VpnSnapshot(
                        state = VpnSnapshot.CONNECTED,
                        reason = when {
                            rollback && record.candidate == null -> "exit_unavailable"
                            rollback -> "restored_previous"
                            slot === record.candidate -> "candidate_active"
                            else -> null
                        },
                        phase = phase.wire,
                        egressAvailable = validated.egressAvailable,
                        overlayOnly = !config.useExit,
                        profileRevision = record.revision,
                        engineVersion = engine.version(),
                        updatedAtMs = System.currentTimeMillis(),
                        connectedSinceMs = System.currentTimeMillis(),
                        userInitiated = userInitiated,
                    ),
                )
            }
            is VpnEngineStart.Failed -> return ActivationFailure(
                start.code, start.errorKey, allowRollback = start.code != "libbox_permission_denied",
            )
        }
        return null
    }

    @Throws(Exception::class)
    private fun establishTun(validated: ValidatedProfile, config: KernelProfile): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setConfigureIntent(openAppIntent())
            .applyTun(validated, config)
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(isActiveNetworkMetered())
        return builder.establish()
    }

    private fun hasPhysicalDns(): Boolean = runCatching {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        val network = cm.physicalNetwork(vpnOwner = true) ?: return false
        cm.getLinkProperties(network)?.dnsServers?.isNotEmpty() == true
    }.getOrDefault(false)

    private fun isActiveNetworkMetered(): Boolean {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return true
            val network = cm.activeNetwork ?: return true
            val caps = cm.getNetworkCapabilities(network) ?: return true
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        } catch (e: Exception) {
            true
        }
    }

    private fun disconnectInternal(reason: String, broadcastAlert: Boolean) {
        generation.incrementAndGet()
        scope.launch { stopAndPublish(reason, broadcastAlert) }
    }

    private fun stopAndPublish(reason: String, broadcastAlert: Boolean) {
        releaseEngine()
        clearExpired()
        publish(
            VpnSnapshot(
                state = VpnSnapshot.STOPPED,
                reason = reason,
                profileRevision = activeRevision,
                updatedAtMs = System.currentTimeMillis(),
            ),
        )
        if (broadcastAlert) notifyAlert(getString(R.string.vpn_alert_revoked))
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun fail(reason: String, errorKey: String, userInitiated: Boolean) {
        releaseEngine()
        if (destroyed) return
        publish(
            VpnSnapshot(
                state = VpnSnapshot.FAILED,
                profileRevision = activeRevision,
                reason = reason,
                errorKey = errorKey,
                phase = snapshot.phase,
                updatedAtMs = System.currentTimeMillis(),
                userInitiated = userInitiated,
                engineVersion = engine.version(),
            ),
        )
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun closeTun() {
        val tun = tunInterface
        tunInterface = null
        runCatching { tun?.close() }
    }

    private fun publish(next: VpnSnapshot) {
        snapshot = next
        runCatching { snapshotStore.writeTextAtomic(SNAPSHOT_FILE, VpnSnapshot.encode(next)) }
        val wire = VpnWire.encode(next)
        for (listener in listeners) {
            try {
                listener.onSnapshot(wire)
            } catch (e: Exception) {
                listeners.remove(listener)
            }
        }
        if (next.state == VpnSnapshot.CONNECTING || next.state == VpnSnapshot.CONNECTED || next.state == VpnSnapshot.PREPARING) {
            updateForegroundNotification(next)
        }
    }

    // ------------------------------------------------------------------ notifications

    private fun createChannels() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        // vpn_status: low importance, ongoing, no sound/vibration.
        nm.createNotificationChannel(
            NotificationChannel(VpnSnapshot.STATUS_CHANNEL_ID, getString(R.string.vpn_notification_channel_status), NotificationManager.IMPORTANCE_LOW).apply {
                setSound(null, null)
                enableVibration(false)
                setShowBadge(false)
            },
        )
        // vpn_alerts: default importance for failures, conflicts and revocation, one alert per incident.
        nm.createNotificationChannel(
            NotificationChannel(VpnSnapshot.ALERT_CHANNEL_ID, getString(R.string.vpn_notification_channel_alerts), NotificationManager.IMPORTANCE_DEFAULT),
        )
    }

    private fun openAppIntent(): PendingIntent {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        return PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun disconnectIntent(): PendingIntent {
        val intent = Intent(this, OwnMeshVpnService::class.java).setAction(ACTION_DISCONNECT)
        return PendingIntent.getService(this, 1, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun statusNotification(text: String): Notification {
        return NotificationCompat.Builder(this, VpnSnapshot.STATUS_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_ownmesh)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openAppIntent())
            .addAction(0, getString(R.string.vpn_notification_disconnect), disconnectIntent())
            .build()
    }

    private fun ensureForeground(text: String) {
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else 0
        runCatching { ServiceCompat.startForeground(this, NOTIFICATION_ID, statusNotification(text), type) }
    }

    private fun updateForegroundNotification(snapshot: VpnSnapshot) {
        val text = when (snapshot.state) {
            VpnSnapshot.CONNECTED -> getString(
                if (snapshot.egressAvailable && !snapshot.overlayOnly) R.string.home_netConnectedExit else R.string.vpn_notification_connected
            )
            VpnSnapshot.CONNECTING -> getString(R.string.vpn_notification_connecting)
            else -> getString(R.string.vpn_notification_preparing)
        }
        runCatching {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.notify(NOTIFICATION_ID, statusNotification(text))
        }
    }

    private fun notifyAlert(text: String) {
        runCatching {
            val notification = NotificationCompat.Builder(this, VpnSnapshot.ALERT_CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_ownmesh)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(text)
                .setAutoCancel(true)
                .setContentIntent(openAppIntent())
                .build()
            getSystemService(NotificationManager::class.java)?.notify(ALERT_NOTIFICATION_ID, notification)
        }
    }

    companion object {
        // Includes asynchronous cleanup from a previous service in the same process.
        private val engineDispatcher = Dispatchers.IO.limitedParallelism(1)
        private val writer = Any()
        private var fetchBusy = false
        const val ACTION_DISCONNECT = "test.ownmesh.app.action.VPN_DISCONNECT"
        const val NOTIFICATION_ID = 4021
        const val ALERT_NOTIFICATION_ID = 4022
        const val SNAPSHOT_FILE = "vpn-snapshot.json"
    }
}
