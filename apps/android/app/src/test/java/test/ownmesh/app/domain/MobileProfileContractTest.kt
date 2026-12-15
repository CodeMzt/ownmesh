// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.io.File
import java.util.concurrent.TimeUnit
import java.time.Instant
import java.nio.file.Files
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import test.ownmesh.app.data.api.SubscriptionFetchOutcome
import test.ownmesh.app.data.secure.EncryptedFileStore
import test.ownmesh.app.data.secure.PlainTestCipher
import test.ownmesh.app.data.store.EncryptedProfileRepository
import test.ownmesh.app.data.store.FetchPurpose
import test.ownmesh.app.data.store.FetchStatus
import test.ownmesh.app.data.store.FetchTicket
import test.ownmesh.app.data.store.ProfileMailbox
import test.ownmesh.app.data.store.ProtectedProfileExchange
import test.ownmesh.app.data.store.RecordMapper
import test.ownmesh.app.vpn.kernelProfile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

class MobileProfileContractTest {
    @Test
    fun consumeControlPlaneFixtures() {
        val python = System.getenv("OWNMESH_CONTROL_PYTHON")
        assumeTrue("Set OWNMESH_CONTROL_PYTHON to the control-plane venv Python", !python.isNullOrBlank())
        require(File(python!!).isAbsolute)
        val fixture = File("../../../tools/mobile_profile_fixture.py").canonicalFile
        val generator = ProcessBuilder(python, "-X", "utf8", fixture.path)
            .redirectError(File(if (File.separator == "\\") "NUL" else "/dev/null"))
            .start()
        val body = generator.inputStream.bufferedReader().use { it.readText() }
        check(generator.waitFor(30, TimeUnit.SECONDS) && generator.exitValue() == 0) { "fixture generation failed" }
        // Keep the synthetic credentials out of Gradle output, assertion diagnostics and test reports.
        val data = runCatching { Json.parseToJsonElement(body).jsonObject }.getOrNull() ?: error("invalid fixture")
        verifyProfiles(data, listOf("100.64.0.11", "fd7a:115c:a1e0::11"))
        verifyProfiles(data.getValue("ipv4").jsonObject, listOf("100.64.0.11"))
    }

    private fun verifyProfiles(data: JsonObject, addresses: List<String>) {
        val b = data.getValue("bundle").jsonObject
        fun field(key: String) = b.getValue(key).jsonPrimitive.content
        val loc = Locator.parse(data.getValue("locator").jsonPrimitive.content) as LocatorParseResult.Valid
        val verified = BundleVerifier.verify(b.toString(), BundleBinding.from(loc.locator), Instant.parse(field("issued_at")))
        if (verified is BundleVerification.Rejected) fail("bundle rejected: " + verified.code)
        val id = b.getValue("device").jsonObject.getValue("id").jsonPrimitive.content
        val dns = b.getValue("dns_rules").jsonArray.map {
            DnsRule(it.jsonObject.getValue("name").jsonPrimitive.content, it.jsonObject.getValue("address").jsonPrimitive.content)
        }
        val binding = MobileBinding(id, dns, MobileBinding.digest(field("membership_key")))
        val ctx = ProfileContext(
            DeviceKind.CLIENT, ProfilePhase.FINAL, field("headscale_url"), field("origin"),
            field("portal_origin"), field("internal_origin"), addresses,
            "mesh/$id", binding,
        )
        val profiles = data.getValue("profiles").jsonObject
        fun payload(name: String) = profiles.getValue(name).toString()
        val join = ctx.copy(expectedPhase = ProfilePhase.JOIN, adoptedAddresses = emptyList())
        val enrolled = RecordMapper.fromBundle((verified as BundleVerification.Verified).bundle, 1L)
        val joined = ProfileValidator.validate(payload("join"), join) as ProfileValidation.Valid
        val record = enrolled.copy(
            bundleConsumed = true,
            candidate = RecordMapper.slot(ProfilePhase.JOIN, joined.profile, payload("join"), null, null, 1L),
        )
        val temp = Files.createTempDirectory("offer").toFile()
        try {
            val repo = EncryptedProfileRepository(EncryptedFileStore(File(temp, "record"), PlainTestCipher()))
            repo.save(record)
            val mailbox = ProfileMailbox(EncryptedFileStore(File(temp, "mailbox"), PlainTestCipher()))
            val server = ProtectedProfileExchange(repo, mailbox, { 1L }, { 1L }) { fail("unexpected revocation") }
            val expected = mapOf("poll" to FetchStatus.UNCHANGED, "join" to FetchStatus.INVALID,
                "invalid_pin" to FetchStatus.INVALID, "invalid_dns" to FetchStatus.INVALID,
                "overlay" to FetchStatus.STAGED, "hy2" to FetchStatus.STAGED, "socks" to FetchStatus.STAGED)
            expected.entries.forEachIndexed { i, (name, status) ->
                val ticket = FetchTicket(FetchPurpose.POLL, record.revision, i + 1L)
                assertEquals(status, server.request(ticket) { url, header, etag ->
                    assertTrue(url == record.subscriptionUrl && header == null && etag == null)
                    SubscriptionFetchOutcome.Ok(payload(name), null)
                })
                if (status == FetchStatus.STAGED) {
                    assertTrue(mailbox.readCandidate(ticket, record)?.profileJson == payload(name))
                    assertTrue(server.finish(ticket.revision, ticket.requestId))
                } else assertTrue(mailbox.readCandidate(ticket, record) == null)
            }
        } finally {
            temp.deleteRecursively()
        }
        for (name in listOf("join", "overlay", "hy2", "socks")) {
            val original = profiles.getValue(name).jsonObject
            val tun = original.getValue("inbounds").jsonArray.single().jsonObject
            assertEquals(JsonPrimitive("gvisor"), tun["stack"])
            for (bad in listOf(null, "system", "mixed", "unknown")) {
                val changed = if (bad == null) tun - "stack" else tun + ("stack" to JsonPrimitive(bad))
                val altered = JsonObject(original + ("inbounds" to JsonArray(listOf(JsonObject(changed)))))
                val context = if (name == "join") join else ctx
                assertTrue(ProfileValidator.validate(altered.toString(), context) is ProfileValidation.Invalid)
            }
        }
        assertFalse(MobileProfileWire.waiting(payload("join"), ctx))
        assertTrue(MobileProfileWire.waiting(payload("poll"), ctx))
        assertTrue(ProfileValidator.validate(payload("poll"), join) is ProfileValidation.Invalid)
        assertTrue(ProfileValidator.validate(payload("join"), join.copy(binding = binding.copy(membershipDigest = null))) is ProfileValidation.Invalid)
        for (name in listOf("overlay", "hy2", "socks")) {
            val verdict = ProfileValidator.validate(payload(name), ctx)
            if (verdict is ProfileValidation.Invalid) fail("$name rejected: ${verdict.code}")
        }
        for (name in listOf("invalid_dns", "invalid_pin")) {
            assertTrue(name, ProfileValidator.validate(payload(name), ctx) is ProfileValidation.Invalid)
        }
        val moved = payload("overlay").replace("100.64.0.0/16", "100.65.0.0/16")
        assertTrue(ProfileValidator.validate(moved, ctx) is ProfileValidation.Invalid)
        val privateRoot = Files.createTempDirectory("ownmesh-kernel-profile").toFile().canonicalFile
        try {
            val instance = field("instance_id")
            fun local(name: String, owner: String = instance): String {
                val raw = profiles.getValue(name).jsonObject
                val config = kernelProfile(raw.toString(), owner, id, privateRoot)
                val parsed = Json.parseToJsonElement(config).jsonObject
                assertFalse(parsed.containsKey("profile"))
                for (key in listOf("dns", "route", "inbounds", "outbounds")) assertTrue(parsed[key] == raw[key])
                val ep = parsed.getValue("endpoints").jsonArray.single().jsonObject
                val original = raw.getValue("endpoints").jsonArray.single().jsonObject
                assertTrue(ep - "state_directory" == original - "state_directory")
                val dir = File(ep.getValue("state_directory").jsonPrimitive.content)
                assertTrue(dir.isDirectory && dir.parentFile == File(privateRoot, "mesh"))
                return dir.name
            }
            val joinState = local("join")
            for (name in listOf("overlay", "hy2", "socks")) assertTrue(joinState == local(name))
            assertFalse(joinState == local("overlay", instance + "-different"))
            assertThrows(IllegalArgumentException::class.java) {
                kernelProfile(payload("overlay"), instance, "unexpected", privateRoot)
            }
        } finally {
            privateRoot.deleteRecursively()
        }
        val wrongResolver = payload("hy2").replace("\"default_domain_resolver\":\"tunnel-dns\"", "\"default_domain_resolver\":\"bootstrap-dns\"")
        assertTrue(ProfileValidator.validate(wrongResolver, ctx) is ProfileValidation.Invalid)
        val socks = payload("socks")
        assertTrue(ProfileValidator.validate(socks.replace("\"detour\":\"overlay\"", "\"detour\":\"direct\""), ctx) is ProfileValidation.Invalid)
        assertTrue(ProfileValidator.validate(socks, ctx.copy(binding = binding.copy(deviceId = "wrong"))) is ProfileValidation.Invalid)
    }
}
