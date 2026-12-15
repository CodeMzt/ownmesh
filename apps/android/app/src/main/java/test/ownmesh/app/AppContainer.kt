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
import test.ownmesh.app.data.secure.AndroidSecretStore
import test.ownmesh.app.data.secure.EncryptedFileStore
import test.ownmesh.app.data.secure.SecretStore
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
class AppContainer(context: Context) {
    private val app = context.applicationContext

    val preferences = AppPreferences(app)
    val secretStore: SecretStore = AndroidSecretStore(app)
    val profileRepository: ProfileRepository = EncryptedProfileRepository(
        EncryptedFileStore(File(app.filesDir, "secrets"), AndroidKeystoreFileCipher()),
    )
    val rawStore: RawFileStore = DirectoryRawFileStore(File(app.filesDir, "state"))
    val tlsPins = TlsPins()
    val cookieJar = InMemoryCookieJar()
    val pairingSigner = AndroidKeystoreSigner()

    @Volatile
    var record: OnboardingRecord? = null

    @Volatile
    var apiBaseOverride: String? = null

    val api = OwnMeshApiClient(
        baseUrlProvider = { resolveBaseUrl() },
        tlsPins = tlsPins,
        cookieJar = cookieJar,
    )

    /** UI-process portal fetcher (bootstrap lookup and initial join fetch before any tunnel). */
    val portalFetcher = PortalFetcher { physicalPortalNetwork(app) }

    internal val mailbox = ProfileMailbox(app.filesDir)
    val vpnController: VpnController = ServiceVpnController(app, rawStore, mailbox) { record?.revision ?: 0L }

    /** Production JNI engine boundary; reports unavailable until libmeshremote.so is packaged. */
    val remoteEngine: RemoteEngine = JniRemoteEngine()

    fun resolveBaseUrl(): String? {
        apiBaseOverride?.let { return normalizeApiBase(it) }
        val current = record ?: return null
        return "${current.origin.trimEnd('/')}/api/v1"
    }

    /** Accepts an admin origin or a full /api/v1 base URL; HTTPS or dev loopback HTTP only. */
    fun normalizeApiBase(input: String): String? {
        var value = input.trim().trimEnd('/')
        if (value.isEmpty()) return null
        val url = value.toHttpUrlOrNull() ?: return null
        val loopback = OwnMeshApiClient.isLoopback(url.host)
        if (url.scheme != "https" && !(url.scheme == "http" && loopback)) return null
        if (url.encodedPath == "/" || url.encodedPath.isEmpty()) value = "$value/api/v1"
        return value
    }
}
