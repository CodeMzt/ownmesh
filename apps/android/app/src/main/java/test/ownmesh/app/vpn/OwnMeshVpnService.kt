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
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import test.ownmesh.app.MainActivity
import test.ownmesh.app.R
import test.ownmesh.app.data.api.PortalFetcher
import test.ownmesh.app.data.api.ProtectedSocketFactory
import test.ownmesh.app.data.api.SubscriptionFetchOutcome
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
 *  - honest failure when the libbox kernel is unavailable: the TUN is closed and the state
 *    becomes FAILED(libbox_not_linked) — it NEVER reports CONNECTED without the kernel.
 */
class OwnMeshVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val listeners = CopyOnWriteArrayList<IVpnStateListener>()

    private val profileRepository: ProfileRepository by lazy {
        EncryptedProfileRepository(EncryptedFileStore(File(filesDir, "secrets"), AndroidKeystoreFileCipher()))
    }
    private val snapshotStore: RawFileStore by lazy { DirectoryRawFileStore(File(filesDir, "state")) }

    @Volatile
    private var snapshot: VpnSnapshot = VpnSnapshot.idle()

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var connecting: Boolean = false

    /** Production always uses LibboxVpnEngine; tests may substitute FakeVpnEngine directly. */
    internal var engine: VpnEngine = LibboxVpnEngine

    private val binder = object : IVpnService.Stub() {
        override fun getSnapshot(): String = VpnSnapshot.encode(this@OwnMeshVpnService.snapshot)

        override fun connect(userInitiated: Boolean) {
            ensureForeground(getString(R.string.vpn_notification_preparing))
            startConnect(userInitiated)
        }

        override fun disconnect() {
            disconnectInternal(VpnSnapshot.REASON_USER_DISCONNECT, broadcastAlert = false)
        }

        override fun refreshProfile() {
            ensureForeground(getString(R.string.vpn_notification_preparing))
            startConnect(userInitiated = false)
        }

        override fun registerListener(listener: IVpnStateListener?) {
            if (listener == null) return
            listeners.addIfAbsent(listener)
            runCatching { listener.onSnapshot(VpnSnapshot.encode(this@OwnMeshVpnService.snapshot)) }
        }

        override fun unregisterListener(listener: IVpnStateListener?) {
            if (listener != null) listeners.remove(listener)
        }

        override fun fetchSubscription(url: String?, bootstrapHeader: String?, etag: String?): String {
            if (url == null) {
                return buildJsonObject { put("status", "failed"); put("error_key", "errors.invalidResponse") }.toString()
            }
            // Protected physical-network fetch: every socket is protected before connecting, so
            // subscription polling never traverses the candidate/current tunnel (09 §5.2).
            val fetcher = PortalFetcher(ProtectedSocketFactory { socket -> protectSocket(socket) })
            val outcome = runBlocking(Dispatchers.IO) { fetcher.fetchSubscription(url, bootstrapHeader, etag) }
            return encodeFetchOutcome(outcome)
        }
    }

    private fun protectSocket(socket: java.net.Socket): Boolean = try {
        protect(socket)
    } catch (e: Exception) {
        false
    }

    private fun encodeFetchOutcome(outcome: SubscriptionFetchOutcome): String = buildJsonObject {
        when (outcome) {
            is SubscriptionFetchOutcome.Ok -> {
                put("status", "ok"); put("body", outcome.profileJson); outcome.etag?.let { put("etag", it) }
            }
            SubscriptionFetchOutcome.NotModified -> put("status", "not_modified")
            SubscriptionFetchOutcome.Unavailable -> put("status", "unavailable")
            SubscriptionFetchOutcome.BootstrapConsumed -> put("status", "consumed")
            is SubscriptionFetchOutcome.BootstrapRejected -> {
                put("status", "rejected"); put("code", outcome.code)
            }
            is SubscriptionFetchOutcome.RateLimited -> {
                put("status", "rate_limited"); outcome.retryAfterSeconds?.let { put("retry_after", it) }
            }
            is SubscriptionFetchOutcome.Failed -> {
                put("status", "failed"); put("error_key", outcome.errorKey)
                outcome.transport?.let { put("transport", it.code) }
            }
        }
    }.toString()

    override fun onCreate() {
        super.onCreate()
        createChannels()
        snapshot = VpnSnapshot.parse(snapshotStore.readText(SNAPSHOT_FILE)) ?: VpnSnapshot.idle()
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                disconnectInternal(VpnSnapshot.REASON_USER_DISCONNECT, broadcastAlert = false)
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                ensureForeground(getString(R.string.vpn_notification_preparing))
                startConnect(userInitiated = true)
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
        // Keep an active VPN running; in this build nothing is ever active, so stop cleanly.
        if (!snapshot.isRunning) stopSelf()
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        closeTun()
        runCatching { engine.stop() }
        scope.cancel()
        listeners.clear()
        super.onDestroy()
    }

    // ------------------------------------------------------------------ connect flow

    private fun startConnect(userInitiated: Boolean) {
        if (connecting) return
        connecting = true
        scope.launch {
            try {
                connectInternal(userInitiated)
            } finally {
                connecting = false
            }
        }
    }

    private fun connectInternal(userInitiated: Boolean) {
        closeTun()
        publish(
            VpnSnapshot(
                state = VpnSnapshot.PREPARING,
                reason = "preparing_profile",
                updatedAtMs = System.currentTimeMillis(),
                userInitiated = userInitiated,
                engineVersion = engine.version(),
            ),
        )
        val record = try {
            profileRepository.load()
        } catch (e: StorageUnavailableException) {
            fail(VpnSnapshot.REASON_STORAGE_LOCKED, "errors.storageUnavailable", userInitiated)
            return
        }
        val slot = selectRunnableSlot(record)
        if (record == null || slot == null || record.profilesPurged) {
            fail(VpnSnapshot.REASON_NO_CONFIRMED_PROFILE, "errors.noProfile", userInitiated)
            return
        }
        val phase = ProfilePhase.fromWire(slot.phase) ?: run {
            fail(VpnSnapshot.REASON_PROFILE_INVALID, "errors.profileInvalid", userInitiated)
            return
        }
        val ctx = ProfileContext(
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
            is ProfileValidation.Invalid -> {
                Log.w(TAG, "profile rejected in :vpn: ${result.code}")
                fail(VpnSnapshot.REASON_PROFILE_INVALID, "errors.profileInvalid", userInitiated, extraReason = result.code)
                return
            }
        }

        // Only a validated overlay profile with a TUN inbound creates a TUN. proxy_only has none.
        val isOverlay = record.isOverlay
        var tun: ParcelFileDescriptor? = null
        if (isOverlay) {
            tun = try {
                establishTun(validated, phase, userInitiated)
            } catch (e: SecurityException) {
                fail(VpnSnapshot.REASON_CONSENT_REQUIRED, "errors.vpnConsentRequired", userInitiated)
                return
            } catch (e: Exception) {
                Log.w(TAG, "establish failed: ${e.javaClass.simpleName}")
                fail(VpnSnapshot.REASON_ESTABLISH_FAILED, "errors.vpnConflict", userInitiated)
                return
            }
            if (tun == null) {
                fail(VpnSnapshot.REASON_ESTABLISH_FAILED, "errors.vpnConflict", userInitiated)
                return
            }
            tunInterface = tun
        }

        publish(
            VpnSnapshot(
                state = VpnSnapshot.CONNECTING,
                reason = "starting_engine",
                phase = phase.wire,
                egressAvailable = validated.egressAvailable,
                overlayOnly = validated.overlayOnly,
                profileRevision = slot.subscriptionRev?.toString() ?: slot.etag,
                updatedAtMs = System.currentTimeMillis(),
                userInitiated = userInitiated,
                engineVersion = engine.version(),
            ),
        )

        // Hand the TUN fd and validated profile to the kernel boundary. The engine borrows the
        // fd only for the start call; VpnService owns and closes the ParcelFileDescriptor.
        val tunFd = tun?.fd ?: -1
        when (val start = engine.start(slot.rawJson, tunFd) { fd -> protect(fd) }) {
            VpnEngineStart.Started -> {
                publish(
                    VpnSnapshot(
                        state = VpnSnapshot.CONNECTED,
                        phase = phase.wire,
                        egressAvailable = validated.egressAvailable,
                        overlayOnly = validated.overlayOnly,
                        profileRevision = slot.subscriptionRev?.toString() ?: slot.etag,
                        engineVersion = engine.version(),
                        updatedAtMs = System.currentTimeMillis(),
                        connectedSinceMs = System.currentTimeMillis(),
                        overlayAddresses = if (phase == ProfilePhase.FINAL) validated.tunAddresses.map { it.substringBefore('/') } else emptyList(),
                        userInitiated = userInitiated,
                    ),
                )
            }
            is VpnEngineStart.Failed -> {
                closeTun()
                fail(start.code, start.errorKey, userInitiated)
            }
        }
    }

    private fun selectRunnableSlot(record: OnboardingRecord?): StoredProfileSlot? {
        if (record == null || record.revokedOrDisabled) return null
        // Candidate first (join or refreshed final), then the confirmed profile.
        return record.candidate ?: record.confirmed ?: record.previous
    }

    @Throws(Exception::class)
    private fun establishTun(validated: ValidatedProfile, phase: ProfilePhase, userInitiated: Boolean): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(validated.mtu)
            .setBlocking(false)
            .setConfigureIntent(openAppIntent())
        if (!userInitiated) {
            // Always-on starts are system-initiated; consent is already granted by the system.
        }
        builder.setMetered(isActiveNetworkMetered())
        var hasIpv4 = false
        var hasIpv6 = false
        for (cidr in validated.tunAddresses) {
            val prefix = Ip.parseCidr(cidr) ?: throw IllegalArgumentException("bad_address")
            val addr = Ip.format(prefix.bytes)
            builder.addAddress(addr, prefix.prefix)
            if (prefix.family == Ip.FAMILY_V4) hasIpv4 = true else hasIpv6 = true
        }
        if (phase == ProfilePhase.FINAL) {
            val routes = validated.routes.mapNotNull { Ip.parseCidr(it) }
            val hasV4Default = routes.any { it.family == Ip.FAMILY_V4 && it.isDefaultRoute }
            val hasV6Default = routes.any { it.family == Ip.FAMILY_V6 && it.isDefaultRoute }
            for (route in routes) builder.addRoute(Ip.format(route.bytes), route.prefix)
            // Auto-route full-tunnel profiles declare default routes implicitly via the kernel
            // route.final; the Builder still needs the full-tunnel routes (09 §5.2).
            if (!hasV4Default) builder.addRoute("0.0.0.0", 0)
            if (!hasV6Default && hasIpv6) builder.addRoute("::", 0)
            for (dns in validated.dnsServers) {
                val address = Ip.parseAddress(dns) ?: continue
                builder.addDnsServer(Ip.format(address))
            }
        }
        // Join phase: route-less bootstrap TUN with link-only 169.254.0.0/16 address(es) only.
        return builder.establish()
    }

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
        runCatching { engine.stop() }
        closeTun()
        publish(
            VpnSnapshot(
                state = VpnSnapshot.STOPPED,
                reason = reason,
                updatedAtMs = System.currentTimeMillis(),
            ),
        )
        if (broadcastAlert) notifyAlert(getString(R.string.vpn_alert_revoked))
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun fail(reason: String, errorKey: String, userInitiated: Boolean, extraReason: String? = null, alert: Boolean = false) {
        publish(
            VpnSnapshot(
                state = VpnSnapshot.FAILED,
                reason = reason,
                errorKey = errorKey,
                phase = snapshot.phase,
                updatedAtMs = System.currentTimeMillis(),
                userInitiated = userInitiated,
                engineVersion = engine.version(),
            ),
        )
        if (extraReason != null) Log.w(TAG, "vpn failed: $reason ($extraReason)")
        if (alert) notifyAlert(getString(R.string.vpn_notification_failed))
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
        val json = VpnSnapshot.encode(next)
        for (listener in listeners) {
            try {
                listener.onSnapshot(json)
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
            VpnSnapshot.CONNECTED -> getString(R.string.vpn_notification_connected)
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
        private const val TAG = "OwnMeshVpn"
        const val ACTION_CONNECT = "test.ownmesh.app.action.VPN_CONNECT"
        const val ACTION_DISCONNECT = "test.ownmesh.app.action.VPN_DISCONNECT"
        const val NOTIFICATION_ID = 4021
        const val ALERT_NOTIFICATION_ID = 4022
        const val SNAPSHOT_FILE = "vpn-snapshot.json"
    }
}
