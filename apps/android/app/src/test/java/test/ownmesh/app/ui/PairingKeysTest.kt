// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import test.ownmesh.app.data.api.ApiJson
import test.ownmesh.app.data.api.normalizeTrustedDevices
import test.ownmesh.app.data.api.str
import test.ownmesh.app.data.secure.AndroidKeystoreSigner
import test.ownmesh.app.domain.ApiException

class PairingKeysTest {
    private val local = PairingKeys("login", "access")
    private val login = """{"id":"login","kind":"admin_login","device_id":"phone"}"""
    private val access = """{"id":"access","kind":"ssh_access","device_id":"phone"}"""
    private fun obj(text: String): JsonObject = ApiJson.json.parseToJsonElement(text).jsonObject
    private fun list(vararg rows: String) = normalizeTrustedDevices(obj("""{"keys":[${rows.joinToString()}],"limit":5}"""))

    @Test fun loginRevokedLocallyOrFromAnotherSessionKeepsRemoteKey() {
        val kept = checkNotNull(local.retained("phone", list(access)))
        assertEquals(PairingKeys(null, "access"), kept)
        assertEquals(kept, local.afterDeletion("phone", list(login).keys.single()))
        assertEquals(kept, kept.retained("phone", list(access)))
        assertFalse("sshPublic" in buildPairingChallengeBody("register"))
        assertFalse("sshPublic" in buildPairingRegisterBody("nonce", "new", "sig", null, "phone"))
        assertEquals("OwnMesh v1\norigin\nregister\nphone\nnonce", AndroidKeystoreSigner.registerMessage("origin", "phone", "nonce", null))
        val reply = obj("""{"kind":"admin_login","id":"new","ssh_key_id":null}""")
        assertEquals(PairingKeys("new", "access"), kept.registered(reply))
        assertNull(kept.registered(obj("""{"kind":"admin_login","id":"new","ssh_key_id":"other"}""")))
    }

    @Test fun remoteRevokedKeepsExactLoginAndBindsOnlyNewAccessKey() {
        val kept = checkNotNull(local.retained("phone", list(login)))
        assertEquals(PairingKeys("login", null), kept)
        assertEquals(kept, local.afterDeletion("phone", list(access).keys.single()))
        assertEquals(kept, kept.retained("phone", list(login)))
        assertEquals("new", buildPairingChallengeBody("register", "new").str("sshPublic"))
        assertEquals("new", buildPairingRegisterBody("nonce", "login", "sig", "new", "phone").str("sshPublic"))
        assertEquals(PairingKeys("login", "new"), kept.registered(obj("""{"kind":"admin_login","id":"login","ssh_key_id":"new"}""")))
        assertNull(kept.registered(obj("""{"kind":"admin_login","id":"changed","ssh_key_id":"new"}""")))
        assertNull(kept.registered(obj("""{"kind":"admin_login","id":"login","ssh_key_id":null}""")))
    }

    @Test fun doNotTreatAnUnknownSourceOrPartialListAsRevocation() {
        val browser = """{"id":"browser","kind":"admin_login","device_id":"phone"}"""
        assertEquals(local, local.afterDeletion("phone", list(browser).keys.single()))
        assertEquals(local, local.afterDeletion("elsewhere", list(access).keys.single()))
        assertEquals(local, local.retained("phone", list(login, access, browser)))
        assertEquals(PairingKeys(null, null), PairingKeys(null, null).retained("phone", list()))
        assertNull(local.retained("phone", list()))
        assertNull(local.retained("elsewhere", list(login, access)))
        assertNull(local.retained("phone", list(login, access.replace("ssh_access", "admin_login"))))
        assertNull(local.retained("phone", list(login, access.replace("\"access\"", "\"another\""))))
        assertThrows(ApiException::class.java) { normalizeTrustedDevices(obj("{}")) }
        assertThrows(ApiException::class.java) { list(login, "{}") }
        for (invalid in listOf("42", "true", "null")) {
            assertThrows(ApiException::class.java) { list(login, access.replace("\"access\"", invalid)) }
        }
    }

    @Test fun aLostReplyDoesNotBindAnUnidentifiedKeyOrSuggestReplacingLogin() {
        val active = list(login, access)
        assertNull(PairingKeys(null, null).retained("phone", active))
        assertNull(PairingKeys("login", null).retained("phone", active))
        assertEquals(PairingKeys(null, "access"), PairingKeys(null, "access").retained("phone", active))
    }
}
