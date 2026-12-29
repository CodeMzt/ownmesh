// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app

import android.content.Context
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import test.ownmesh.app.data.api.InMemoryCookieJar
import test.ownmesh.app.data.api.OwnMeshApiClient
import test.ownmesh.app.data.api.PortalFetcher
import test.ownmesh.app.data.api.physicalPortalNetwork
import test.ownmesh.app.data.api.TlsPins
import test.ownmesh.app.data.secure.AndroidKeystoreFileCipher
import test.ownmesh.app.data.secure.AndroidKeystoreSigner
import test.ownmesh.app.data.secure.AndroidKeystoreSshKey
import test.ownmesh.app.data.secure.AndroidSecretStore
import test.ownmesh.app.data.secure.EncryptedFileStore
import test.ownmesh.app.data.secure.SecretStore
import test.ownmesh.app.data.secure.SshKeySigner
import test.ownmesh.app.data.store.AppPreferences
import test.ownmesh.app.data.store.DirectoryRawFileStore
import test.ownmesh.app.data.store.EncryptedProfileRepository
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.ProfileRepository
import test.ownmesh.app.data.store.ProfileMailbox
import test.ownmesh.app.data.store.RawFileStore
import test.ownmesh.app.nativebridge.JniRemoteEngine
import test.ownmesh.app.nativebridge.RemoteEngine
import test.ownmesh.app.vpn.ServiceVpnController
import test.ownmesh.app.vpn.VpnController
import java.io.File

/**
 * Manual dependency graph (single `app` module with strict package layering:
 * domain / data.api / data.secure / data.store / vpn / nativebridge / ui, see README).
 */
internal interface AppContainerBindings {
    val preferences: AppPreferences
    val secretStore: SecretStore
    val profileRepository: ProfileRepository
    val rawStore: RawFileStore
    val tlsPins: TlsPins
    val cookieJar: InMemoryCookieJar
    val pairingSigner: AndroidKeystoreSigner
    val sshKeySigner: SshKeySigner
    var record: OnboardingRecord?
    var apiBaseOverride: String?
    val api: OwnMeshApiClient
    val portalFetcher: PortalFetcher
    val vpnController: VpnController
    val remoteEngine: RemoteEngine
    fun profileMailboxRevoked(record: OnboardingRecord): Boolean
    fun resolveBaseUrl(): String?
    fun normalizeApiBase(input: String): String?
}

class AppContainer(context: Context) : AppContainerBindings {
    private val app = context.applicationContext

    override val preferences = AppPreferences(app)
    override val secretStore: SecretStore = AndroidSecretStore(app)
    override val profileRepository: ProfileRepository = EncryptedProfileRepository(
        EncryptedFileStore(File(app.filesDir, "secrets"), AndroidKeystoreFileCipher()),
    )
    override val rawStore: RawFileStore = DirectoryRawFileStore(File(app.filesDir, "state"))
    override val tlsPins = TlsPins()
    override val cookieJar = InMemoryCookieJar()
    override val pairingSigner = AndroidKeystoreSigner()
    override val sshKeySigner: SshKeySigner = AndroidKeystoreSshKey()

    @Volatile
    override var record: OnboardingRecord? = null

    @Volatile
    override var apiBaseOverride: String? = null

    override val api = OwnMeshApiClient(
        baseUrlProvider = { resolveBaseUrl() },
        tlsPins = tlsPins,
        cookieJar = cookieJar,
    )

    /** UI-process portal fetcher (bootstrap lookup and initial join fetch before any tunnel). */
    override val portalFetcher = PortalFetcher { physicalPortalNetwork(app) }

    internal val mailbox = ProfileMailbox(app.filesDir)
    override val vpnController: VpnController = ServiceVpnController(app, rawStore, mailbox) { record?.revision ?: 0L }

    /** Production JNI engine boundary; reports unavailable until libmeshremote.so is packaged. */
    override val remoteEngine: RemoteEngine = JniRemoteEngine(
        if (BuildConfig.BUNDLED_REMOTE && !BuildConfig.RFB_FIXTURE) sshKeySigner else null,
    )

    override fun profileMailboxRevoked(record: OnboardingRecord): Boolean = mailbox.revoked(record)

    override fun resolveBaseUrl(): String? {
        apiBaseOverride?.let { return normalizeApiBase(it) }
        val current = record ?: return null
        return "${current.origin.trimEnd('/')}/api/v1"
    }

    /** Accepts an admin origin or a full /api/v1 base URL; HTTPS or dev loopback HTTP only. */
    override fun normalizeApiBase(input: String): String? {
        var value = input.trim().trimEnd('/')
        if (value.isEmpty()) return null
        val url = value.toHttpUrlOrNull() ?: return null
        val loopback = OwnMeshApiClient.isLoopback(url.host)
        if (url.scheme != "https" && !(url.scheme == "http" && loopback)) return null
        if (url.encodedPath == "/" || url.encodedPath.isEmpty()) value = "$value/api/v1"
        return value
    }
}

/** Minimal bindings for remote-only ViewModel tests; every non-remote dependency fails loudly. */
internal class RemoteOnlyContainer(override val remoteEngine: RemoteEngine) : AppContainerBindings {
    private fun unavailable(): Nothing = error("not available in remote-only container")
    override val preferences: AppPreferences get() = unavailable()
    override val secretStore: SecretStore get() = unavailable()
    override val profileRepository: ProfileRepository get() = unavailable()
    override val rawStore: RawFileStore get() = unavailable()
    override val tlsPins: TlsPins get() = unavailable()
    override val cookieJar: InMemoryCookieJar get() = unavailable()
    override val pairingSigner: AndroidKeystoreSigner get() = unavailable()
    override val sshKeySigner: SshKeySigner get() = unavailable()
    override var record: OnboardingRecord?
        get() = unavailable()
        set(_) = unavailable()
    override var apiBaseOverride: String?
        get() = unavailable()
        set(_) = unavailable()
    override val api: OwnMeshApiClient get() = unavailable()
    override val portalFetcher: PortalFetcher get() = unavailable()
    override val vpnController: VpnController get() = unavailable()
    override fun profileMailboxRevoked(record: OnboardingRecord): Boolean = unavailable()
    override fun resolveBaseUrl(): String? = unavailable()
    override fun normalizeApiBase(input: String): String? = unavailable()
}
