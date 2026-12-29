// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import test.ownmesh.app.data.api.str
import test.ownmesh.app.data.secure.SecretStore
import test.ownmesh.app.domain.TrustedDeviceKey
import test.ownmesh.app.domain.TrustedDevicesInfo

internal const val KEY_ADMIN_KEY_ID = "pairing_admin_key_id"
internal const val KEY_SSH_KEY_ID = "pairing_ssh_key_id"

internal data class PairingKeys(val login: String?, val ssh: String?) {
    val complete get() = login != null && ssh != null

    /** No list entry for another client (including another browser login) belongs to this app. */
    fun retained(deviceId: String, trusted: TrustedDevicesInfo): PairingKeys? {
        val keys = trusted.keys
        if (deviceId.isBlank() || login?.isBlank() == true || ssh?.isBlank() == true ||
            keys.distinctBy { it.id }.size != keys.size || keys.any {
                it.deviceId != deviceId || it.id.isBlank() || when (it.kind) {
                    "admin_login" -> it.id == ssh
                    "ssh_access" -> it.id != ssh || it.id == login
                    else -> true
                }
            }
        ) return null
        val active = PairingKeys(
            login?.takeIf { id -> keys.any { it.id == id } },
            ssh?.takeIf { id -> keys.any { it.id == id } },
        )
        // Legacy IDs have no enrollment marker. If neither matches, this may be a different instance.
        if (active.login == null && active.ssh == null && active != this) return null
        return active
    }

    /** A successful DELETE confirms only the named key, never another alias on this device. */
    fun afterDeletion(deviceId: String, removed: TrustedDeviceKey): PairingKeys {
        if (deviceId != removed.deviceId || login == ssh) return this
        return when {
            removed.kind == "admin_login" && removed.id == login -> copy(login = null)
            removed.kind == "ssh_access" && removed.id == ssh -> copy(ssh = null)
            else -> this
        }
    }

    /** A login-only registration returns a null ssh_key_id. Do not replace the surviving SSH handle. */
    fun registered(reply: JsonObject): PairingKeys? {
        val loginId = reply.str("id")?.takeIf { it.isNotBlank() } ?: return null
        if (reply.str("kind") != "admin_login" || login != null && loginId != login) return null
        if (ssh != null && reply["ssh_key_id"] != null && reply["ssh_key_id"] != JsonNull) return null
        val sshId = ssh ?: reply.str("ssh_key_id")?.takeIf { it.isNotBlank() } ?: return null
        return if (sshId == loginId) null else PairingKeys(loginId, sshId)
    }
}

internal fun SecretStore.pairingKeys() = PairingKeys(getString(KEY_ADMIN_KEY_ID), getString(KEY_SSH_KEY_ID))
