// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.store

import java.io.File
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import test.ownmesh.app.data.api.PortalFetcher
import test.ownmesh.app.data.api.SubscriptionFetchOutcome
import test.ownmesh.app.data.secure.AndroidKeystoreFileCipher
import test.ownmesh.app.data.secure.EncryptedFileStore
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.domain.Hex
import test.ownmesh.app.domain.MobileBinding
import test.ownmesh.app.domain.MobileProfileWire
import test.ownmesh.app.domain.ProfileContext
import test.ownmesh.app.domain.ProfilePhase
import test.ownmesh.app.domain.ProfileValidation
import test.ownmesh.app.domain.ProfileValidator
import test.ownmesh.app.domain.TransportError

enum class FetchPurpose(val wire: Int) {
    FINAL(1), POLL(2), REFRESH(3);

    fun accepts(record: OnboardingRecord): Boolean {
        if (record.profilesPurged || record.revokedOrDisabled || record.needsNewBundle ||
            record.revision <= 0 || !PortalFetcher.isAllowedSubscriptionUrl(record.subscriptionUrl) ||
            record.subscriptionUrl != record.portalOrigin + "/sub/" + record.token
        ) return false
        return when (this) {
            FINAL -> record.bundleConsumed || record.bootstrapId?.let { Hex.isLowerHex(it, 32) } == true
            POLL -> record.bundleConsumed && record.isOverlay && record.candidate?.phase == "join"
            REFRESH -> record.bundleConsumed && record.confirmed?.phase == "final"
        }
    }
}

internal enum class FetchStatus(val wire: Int) {
    STAGED(1), UNCHANGED(2), REVOKED(3), CONSUMED(4), REJECTED(5), LIMITED(6),
    UNAVAILABLE(7), INVALID(8), STALE(9), LOCKED(10), PROTECT_FAILED(11),
    NETWORK_CHANGED(12), NO_PHYSICAL_NETWORK(13), BUSY(14), TLS_FAILED(15);

    fun outcome(): SubscriptionFetchOutcome = when (this) {
        UNCHANGED -> SubscriptionFetchOutcome.NotModified
        REVOKED -> SubscriptionFetchOutcome.Unavailable
        CONSUMED -> SubscriptionFetchOutcome.BootstrapConsumed
        REJECTED -> SubscriptionFetchOutcome.BootstrapRejected("bootstrap_invalid")
        LIMITED -> SubscriptionFetchOutcome.RateLimited(null)
        INVALID -> SubscriptionFetchOutcome.Failed("errors.profileInvalid", TransportError.INVALID_RESPONSE)
        LOCKED -> SubscriptionFetchOutcome.Failed("errors.storageUnavailable", TransportError.STORAGE_UNAVAILABLE)
        TLS_FAILED -> SubscriptionFetchOutcome.Failed("errors.tlsFailed", TransportError.TLS)
        else -> SubscriptionFetchOutcome.Failed("errors.networkUnreachable", when (this) {
            PROTECT_FAILED -> TransportError.PROTECT_UNAVAILABLE
            NETWORK_CHANGED -> TransportError.PHYSICAL_CHANGED
            NO_PHYSICAL_NETWORK -> TransportError.PHYSICAL_UNAVAILABLE
            STALE, BUSY, STAGED -> TransportError.ABORTED
            else -> TransportError.NETWORK
        })
    }
}

internal data class FetchTicket(val purpose: FetchPurpose, val revision: Long, val requestId: Long)

internal fun OnboardingRecord.identity() = MobileBinding.digest(
    listOf(instanceId, deviceId, token).joinToString("\u0000"),
)

private fun OnboardingRecord.context() = ProfileContext(
    deviceKindEnum, ProfilePhase.FINAL, headscaleUrl, origin, portalOrigin, internalOrigin,
    adoptedAddresses, (candidate ?: confirmed ?: previous)?.stateDirectory, mobileBinding,
)

private fun String?.safeEtag() = this?.takeIf { value ->
    value.length in 1..256 && value.all { it.code in 32..126 }
}

@Serializable
private class Offer(
    val purpose: Int, val revision: Long, val requestId: Long, val subject: String,
    val profile: String, val etag: String?,
)

/** The VPN process owns both files. Only the read operations are used in the UI process. */
internal class ProfileMailbox(private val store: EncryptedFileStore) {
    constructor(files: File) : this(EncryptedFileStore(
        File(files, "profile-handoff"), AndroidKeystoreFileCipher("ownmesh_profile_handoff_v1"),
    ))

    @Volatile private var denied: String? = null

    private fun write(name: String, value: String) {
        val bytes = value.toByteArray()
        try { store.write(name, bytes) } finally { bytes.fill(0) }
    }

    private fun read(name: String): String? {
        val bytes = store.read(name) ?: return null
        return try {
            bytes.decodeToString(throwOnInvalidSequence = true)
        } catch (_: Exception) {
            throw StorageUnavailableException("handoff_invalid")
        } finally {
            bytes.fill(0)
        }
    }

    fun revoked(record: OnboardingRecord): Boolean {
        if (denied != null && denied == record.identity()) return true
        val marker = read(REVOKED) ?: return false
        if (!marker.matches(Regex("revoked-v1:[A-Za-z0-9+/]{43}="))) {
            throw StorageUnavailableException("revocation_invalid")
        }
        return marker == "revoked-v1:" + record.identity()
    }

    fun revoke(record: OnboardingRecord) {
        val subject = record.identity()
        denied = subject
        write(REVOKED, "revoked-v1:" + subject)
        discard()
    }

    fun discard() = store.delete(STAGED)

    fun stage(ticket: FetchTicket, record: OnboardingRecord, result: SubscriptionFetchOutcome.Ok) {
        val offer = Offer(ticket.purpose.wire, ticket.revision, ticket.requestId, record.identity(),
            result.profileJson, result.etag.safeEtag())
        write(STAGED, Json.encodeToString(Offer.serializer(), offer))
    }

    /** Read is provisional. The caller must still consume the live service lease. */
    fun readCandidate(ticket: FetchTicket, record: OnboardingRecord): SubscriptionFetchOutcome.Ok? {
        if (record.revision != ticket.revision || !ticket.purpose.accepts(record) || revoked(record)) return null
        val raw = read(STAGED) ?: return null
        val offer = try { Json.decodeFromString(Offer.serializer(), raw) } catch (_: Exception) { return null }
        if (offer.revision != ticket.revision || offer.requestId != ticket.requestId ||
            offer.purpose != ticket.purpose.wire || offer.subject != record.identity()
        ) return null
        return SubscriptionFetchOutcome.Ok(offer.profile, offer.etag.safeEtag())
    }

    private companion object {
        const val STAGED = "pending.enc"
        const val REVOKED = "revoked.enc"
    }
}

/** Single-flight service writer. No lock is held across DNS, TLS or response streaming. */
internal class ProtectedProfileExchange(
    private val records: ProfileRepository,
    private val mailbox: ProfileMailbox,
    private val epoch: () -> Long,
    private val now: () -> Long,
    private val onRevoked: () -> Unit,
) {
    private class Lease(val ticket: FetchTicket, val epoch: Long, val expires: Long)
    private var pending: Lease? = null
    private var busy = false

    fun request(
        ticket: FetchTicket,
        fetch: (String, String?, String?) -> SubscriptionFetchOutcome,
    ): FetchStatus {
        if (ticket.revision <= 0 || ticket.requestId <= 0) return FetchStatus.INVALID
        val start = synchronized(this) {
            if (busy || pending?.let { it.epoch == epoch() && now() < it.expires } == true) return FetchStatus.BUSY
            pending = null
            busy = true
            epoch()
        }
        try {
            if (start < 0L) return FetchStatus.STALE
            mailbox.discard()
            val record = records.load() ?: return FetchStatus.STALE
            if (record.revision != ticket.revision || !ticket.purpose.accepts(record)) return FetchStatus.STALE
            if (mailbox.revoked(record)) {
                onRevoked()
                return FetchStatus.REVOKED
            }
            val bootstrap = if (ticket.purpose == FetchPurpose.FINAL && !record.bundleConsumed) record.bootstrapId else null
            val etag = if (bootstrap == null && ticket.purpose != FetchPurpose.POLL) record.confirmed?.etag.safeEtag() else null
            val response = fetch(record.subscriptionUrl, bootstrap, etag)
            val latest = records.load() ?: return FetchStatus.STALE
            if (latest.identity() != record.identity()) return FetchStatus.STALE
            // A uniform 404 for this token stays terminal even if the UI rotates the local
            // revision while the request is in flight. Never revoke a replacement token.
            if (response === SubscriptionFetchOutcome.Unavailable) {
                try {
                    mailbox.revoke(latest)
                } catch (_: StorageUnavailableException) {
                    // Still signal the UI writer to purge the main record on a storage failure.
                } finally {
                    onRevoked()
                }
                return FetchStatus.REVOKED
            }
            if (epoch() != start || latest.revision != record.revision) return FetchStatus.STALE
            return when (response) {
                is SubscriptionFetchOutcome.Ok -> {
                    val ctx = record.context()
                    if (ticket.purpose == FetchPurpose.POLL && MobileProfileWire.waiting(response.profileJson, ctx)) {
                        return FetchStatus.UNCHANGED
                    }
                    if (ProfileValidator.validate(response.profileJson, ctx) !is ProfileValidation.Valid) return FetchStatus.INVALID
                    mailbox.stage(ticket, record, response)
                    synchronized(this) {
                        if (epoch() != start || records.load()?.revision != ticket.revision) {
                            mailbox.discard()
                            return FetchStatus.STALE
                        }
                        pending = Lease(ticket, start, now() + LEASE_MS)
                    }
                    FetchStatus.STAGED
                }
                SubscriptionFetchOutcome.NotModified -> if (etag != null) FetchStatus.UNCHANGED else FetchStatus.INVALID
                SubscriptionFetchOutcome.BootstrapConsumed -> FetchStatus.CONSUMED
                is SubscriptionFetchOutcome.BootstrapRejected -> FetchStatus.REJECTED
                is SubscriptionFetchOutcome.RateLimited -> FetchStatus.LIMITED
                is SubscriptionFetchOutcome.Failed -> when (response.transport) {
                    TransportError.PHYSICAL_UNAVAILABLE -> FetchStatus.NO_PHYSICAL_NETWORK
                    TransportError.PHYSICAL_CHANGED -> FetchStatus.NETWORK_CHANGED
                    TransportError.PROTECT_UNAVAILABLE -> FetchStatus.PROTECT_FAILED
                    TransportError.TLS -> FetchStatus.TLS_FAILED
                    else -> FetchStatus.UNAVAILABLE
                }
                SubscriptionFetchOutcome.Unavailable -> FetchStatus.REVOKED
            }
        } catch (_: StorageUnavailableException) {
            return FetchStatus.LOCKED
        } catch (_: Exception) {
            return FetchStatus.INVALID
        } finally {
            synchronized(this) { busy = false }
        }
    }

    /** Also called on service startup. Never delete a replacement offer while it is live. */
    @Synchronized
    fun clearExpired() {
        if (busy || pending?.let { it.epoch == epoch() && now() < it.expires } == true) return
        pending = null
        mailbox.discard()
    }

    companion object {
        const val LEASE_MS = 30_000L
    }

    @Synchronized
    fun finish(revision: Long, requestId: Long): Boolean {
        val lease = pending ?: return false
        if (lease.ticket.revision != revision || lease.ticket.requestId != requestId) return false
        pending = null
        return try {
            mailbox.discard()
            lease.epoch == epoch() && now() < lease.expires && records.load()?.revision == revision
        } catch (_: Exception) {
            false
        }
    }
}
