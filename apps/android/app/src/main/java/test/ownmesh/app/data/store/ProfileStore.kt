// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.store

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import test.ownmesh.app.data.secure.EncryptedFileStore
import test.ownmesh.app.data.secure.FileCipher
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.domain.BootstrapBundle
import test.ownmesh.app.domain.BundlePurpose
import test.ownmesh.app.domain.DeviceKind
import test.ownmesh.app.domain.DnsRule
import test.ownmesh.app.domain.MobileBinding
import test.ownmesh.app.domain.ProfilePhase
import test.ownmesh.app.domain.ValidatedProfile
import java.io.File
import java.security.SecureRandom

/**
 * Persisted onboarding state and profile slots (docs/design/09 §1.3, §5.5 rule 3).
 *  - join / candidate / previous / confirmed profile files live under app-private storage;
 *  - the whole record is AES-256-GCM encrypted with an Android Keystore key via
 *    [EncryptedFileStore] and written atomically (temp + fsync + rename);
 *  - readers reject unsupported schema versions and fail closed on corruption;
 *  - nothing here is plaintext, logged, or backed up (`allowBackup=false`).
 */
@Serializable
data class StoredKey(
    val kid: String,
    val purpose: String,
    val publicKey: String,
    val notBefore: String,
    val notAfter: String,
    val status: String? = null,
)

@Serializable
data class StoredDnsRule(val name: String, val address: String)

@Serializable
data class StoredProfileSlot(
    val phase: String,
    val schemaVersion: Int,
    val etag: String? = null,
    val subscriptionRev: Long? = null,
    val egressAvailable: Boolean,
    val overlayOnly: Boolean,
    val tunAddresses: List<String>,
    val routes: List<String>,
    val dnsServers: List<String>,
    val mtu: Int,
    val stateDirectory: String?,
    val rawJson: String,
    val storedAtMs: Long,
)

@Serializable
data class OnboardingRecord(
    val schemaVersion: Int = 1,
    val purpose: String,
    val deviceId: String,
    val deviceName: String,
    val deviceKind: String,
    val instanceId: String,
    val origin: String,
    val portalOrigin: String,
    val internalOrigin: String,
    val headscaleUrl: String? = null,
    val subscriptionUrl: String,
    val token: String,
    val bootstrapId: String? = null,
    val membershipKeyPresent: Boolean = false,
    val membershipDigest: String? = null,
    val controlCa: String? = null,
    val authorityKeys: List<StoredKey>,
    val hostPolicyKeys: List<StoredKey> = emptyList(),
    val passwordTicketKeys: List<StoredKey> = emptyList(),
    val dnsRules: List<StoredDnsRule> = emptyList(),
    val fingerprint: String,
    val issuedAt: String,
    val expires: String,
    val adoptedAddresses: List<String> = emptyList(),
    val confirmed: StoredProfileSlot? = null,
    val candidate: StoredProfileSlot? = null,
    val previous: StoredProfileSlot? = null,
    val bundleConsumed: Boolean = false,
    val needsNewBundle: Boolean = false,
    val profilesPurged: Boolean = false,
    val subscriptionRev: Long? = null,
    val lastRefreshAtMs: Long? = null,
    val confirmedAtMs: Long? = null,
    val savedAtMs: Long = 0,
    val revokedOrDisabled: Boolean = false,
    val revision: Long = 0,
) {
    val deviceKindEnum: DeviceKind get() = DeviceKind.entries.firstOrNull { it.wire == deviceKind } ?: DeviceKind.CLIENT
    val purposeEnum: BundlePurpose get() = BundlePurpose.entries.firstOrNull { it.wire == purpose } ?: BundlePurpose.ENROLL
    val isOverlay: Boolean get() = deviceKindEnum.isOverlay
    val mobileBinding: MobileBinding get() = MobileBinding(deviceId, dnsRules.map { DnsRule(it.name, it.address) }, membershipDigest)
}

private val revisionRandom = SecureRandom()

/** Fresh local identity for every durable replacement, independent of portal ETags. */
internal fun newRevision(): Long {
    while (true) {
        val value = revisionRandom.nextLong() and Long.MAX_VALUE
        if (value > 0) return value
    }
}

object RecordMapper {
    fun fromBundle(bundle: BootstrapBundle, nowMs: Long): OnboardingRecord = OnboardingRecord(
        purpose = bundle.purpose.wire,
        deviceId = bundle.device.id,
        deviceName = bundle.device.name,
        deviceKind = bundle.device.kind.wire,
        instanceId = bundle.instanceId,
        origin = bundle.origin,
        portalOrigin = bundle.portalOrigin,
        internalOrigin = bundle.internalOrigin,
        headscaleUrl = bundle.headscaleUrl,
        subscriptionUrl = bundle.subscriptionUrl,
        token = bundle.token,
        bootstrapId = bundle.bootstrapId,
        membershipKeyPresent = bundle.membershipKey != null,
        membershipDigest = bundle.membershipKey?.let(MobileBinding::digest),
        controlCa = bundle.controlCa,
        authorityKeys = bundle.authorityKeys.map { StoredKey(it.kid, it.purpose, it.publicKey, it.notBefore.toString(), it.notAfter.toString(), it.status.wire) },
        hostPolicyKeys = bundle.hostPolicyKeys.map { StoredKey(it.kid, it.purpose, it.publicKey, it.notBefore.toString(), it.notAfter.toString()) },
        passwordTicketKeys = bundle.passwordTicketKeys.map { StoredKey(it.kid, it.purpose, it.publicKey, it.notBefore.toString(), it.notAfter.toString()) },
        dnsRules = bundle.dnsRules.map { StoredDnsRule(it.name, it.address) },
        fingerprint = bundle.fingerprint,
        issuedAt = bundle.issuedAt.toString(),
        expires = bundle.expires.toString(),
        savedAtMs = nowMs,
        revision = newRevision(),
    )

    fun slot(phase: ProfilePhase, validated: ValidatedProfile, rawJson: String, etag: String?, subscriptionRev: Long?, nowMs: Long): StoredProfileSlot =
        StoredProfileSlot(
            phase = phase.wire,
            schemaVersion = 1,
            etag = etag,
            subscriptionRev = subscriptionRev,
            egressAvailable = validated.egressAvailable,
            overlayOnly = validated.overlayOnly,
            tunAddresses = validated.tunAddresses,
            routes = validated.routes,
            dnsServers = validated.dnsServers,
            mtu = validated.mtu,
            stateDirectory = validated.stateDirectory,
            rawJson = rawJson,
            storedAtMs = nowMs,
        )
}

interface ProfileRepository {
    fun load(): OnboardingRecord?
    fun save(record: OnboardingRecord)
    fun clear()
}

/** UI is the only writer of onboarding.enc. Calls from different Activities share this lock. */
internal fun ProfileRepository.replaceIfCurrent(record: OnboardingRecord): OnboardingRecord? =
    synchronized(this) {
        val current = load()
        if (current == null || current.revision != record.revision ||
            current.instanceId != record.instanceId || current.deviceId != record.deviceId
        ) null else record.copy(revision = newRevision()).also(::save)
    }

internal fun OnboardingRecord.purged() = copy(
    confirmed = null, candidate = null, previous = null, token = "", subscriptionUrl = "",
    bootstrapId = null, membershipKeyPresent = false, membershipDigest = null,
    profilesPurged = true, needsNewBundle = true, revokedOrDisabled = true, adoptedAddresses = emptyList(),
)

internal fun OnboardingRecord.sameEnrollment(other: OnboardingRecord): Boolean =
    !other.revokedOrDisabled && !other.profilesPurged && deviceId == other.deviceId &&
        instanceId == other.instanceId && deviceKind == other.deviceKind && origin == other.origin &&
        portalOrigin == other.portalOrigin && internalOrigin == other.internalOrigin &&
        headscaleUrl == other.headscaleUrl

class EncryptedProfileRepository(private val store: EncryptedFileStore) : ProfileRepository {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }

    override fun load(): OnboardingRecord? {
        val bytes = store.read(FILE_NAME) ?: return null
        val record = try {
            json.decodeFromString(OnboardingRecord.serializer(), bytes.toString(Charsets.UTF_8))
        } catch (e: Exception) {
            throw StorageUnavailableException("record_corrupt", e)
        } finally {
            bytes.fill(0)
        }
        if (record.schemaVersion != SCHEMA_VERSION) throw StorageUnavailableException("record_schema_unsupported")
        return record
    }

    @Synchronized
    override fun save(record: OnboardingRecord) {
        val encoded = json.encodeToString(OnboardingRecord.serializer(), record.copy(schemaVersion = SCHEMA_VERSION))
        val plaintext = encoded.toByteArray(Charsets.UTF_8)
        try {
            store.write(FILE_NAME, plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    override fun clear() {
        store.delete(FILE_NAME)
    }

    companion object {
        const val FILE_NAME = "onboarding.enc"
        const val SCHEMA_VERSION = 1
    }
}

/** Plain JSON file for the non-secret VPN state snapshot shared with the UI process. */
interface RawFileStore {
    fun readText(name: String): String?
    fun writeTextAtomic(name: String, text: String)
    fun delete(name: String)
}

class DirectoryRawFileStore(private val directory: File) : RawFileStore {
    override fun readText(name: String): String? {
        val file = File(directory, name)
        return if (file.exists()) runCatching { file.readText(Charsets.UTF_8) }.getOrNull() else null
    }

    override fun writeTextAtomic(name: String, text: String) {
        if (!directory.exists()) directory.mkdirs()
        val target = File(directory, name)
        val temp = File(directory, "$name.tmp")
        java.io.FileOutputStream(temp).use { out ->
            out.write(text.toByteArray(Charsets.UTF_8))
            out.flush()
            out.fd.sync()
        }
        if (!temp.renameTo(target)) {
            if (target.exists()) target.delete()
            if (!temp.renameTo(target)) throw StorageUnavailableException("snapshot_rename_failed")
        }
    }

    override fun delete(name: String) {
        val file = File(directory, name)
        if (file.exists()) file.delete()
    }
}

@Suppress("unused")
fun testCipherStore(dir: File, cipher: FileCipher): EncryptedFileStore = EncryptedFileStore(dir, cipher)
