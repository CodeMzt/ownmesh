// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.store

import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import test.ownmesh.app.data.api.SubscriptionFetchOutcome
import test.ownmesh.app.data.secure.EncryptedFileStore
import test.ownmesh.app.data.secure.FileCipher
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.domain.DeviceKind
import test.ownmesh.app.domain.TransportError
import test.ownmesh.app.vpn.ActivationFailure
import test.ownmesh.app.vpn.VpnSnapshot
import test.ownmesh.app.vpn.VpnWire
import test.ownmesh.app.vpn.activateProfile

class ProfileHandoffTest {
    @get:Rule val root = TemporaryFolder()

    private val body = """{"profile":{"schema_version":1,"phase":"final","egress_available":false},"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","rules":[]}}"""
    private val origin = "https://mesh.example.test"
    private val slot = StoredProfileSlot("final", 1, "confirmed", null, false, false,
        emptyList(), emptyList(), emptyList(), 1280, null, body, 1)
    private val base = OnboardingRecord(
        purpose = "enroll", deviceId = "device", deviceName = "synthetic", deviceKind = DeviceKind.PROXY_ONLY.wire,
        instanceId = "instance", origin = "https://admin.example.test", portalOrigin = origin,
        internalOrigin = "https://internal.example.test", subscriptionUrl = origin + "/sub/" + "a".repeat(43),
        token = "a".repeat(43), authorityKeys = emptyList(), fingerprint = "", issuedAt = "", expires = "",
        bundleConsumed = true, confirmed = slot, revision = 7L,
    )
    private val ticket = FetchTicket(FetchPurpose.REFRESH, 7L, 123L)
    private val result = SubscriptionFetchOutcome.Ok(body, "next")
    private val cipher = TestAead()
    private val repo by lazy {
        EncryptedProfileRepository(EncryptedFileStore(root.newFolder("record"), cipher)).also { it.save(base) }
    }
    private val mailbox by lazy { ProfileMailbox(EncryptedFileStore(root.newFolder("handoff"), TestAead())) }
    private var now = 1000L
    private var epoch = 1L
    private var stopped = 0

    private fun server() = ProtectedProfileExchange(repo, mailbox, { epoch }, { now }) { stopped++ }
    private val exchange by lazy { server() }

    @Test fun scalarBinderOnlyAndSameUid() {
        val path = File("src/main/aidl/test/ownmesh/app/vpn")
        for (name in listOf("IVpnService", "IVpnStateListener")) {
            val methods = File(path, "$name.aidl").readLines().map { it.trim() }.filter { it.endsWith(");") }
            assertEquals(if (name == "IVpnService") 8 else 1, methods.size)
            for (method in methods) {
                assertTrue(Regex("""(void|int|boolean|long\[\]) \w+\(((boolean|long|int|IVpnStateListener|in long\[\]) \w+(, )?)*\);""").matches(method))
            }
        }
        VpnWire.checkUid(41, 41)
        assertThrows(SecurityException::class.java) { VpnWire.checkUid(42, 41) }
    }

    @Test fun frameIsFixedAndUnknownCodesFailClosed() {
        val snapshot = VpnSnapshot(state = "connected", phase = "final", reason = "candidate_active",
            updatedAtMs = 5000, connectedSinceMs = 5000, profileRevision = 7L, egressAvailable = true)
        val frame = VpnWire.encode(snapshot)
        assertEquals(11, frame.size)
        assertEquals(snapshot, VpnWire.decode(frame))
        assertNull(VpnWire.decode(frame + 0L))
        assertNull(VpnWire.decode(VpnWire.encode(snapshot.copy(reason = "unmapped"))))
        assertNull(VpnWire.decode(frame.clone().apply { this[6] = 8 }))
        assertTrue(snapshot.appliesTo(7, true, 5000))
        assertFalse(snapshot.appliesTo(7, false, 5000))
        assertFalse(snapshot.appliesTo(8, true, 5000))
        assertFalse(snapshot.appliesTo(7, true, 15001))
        assertFalse(snapshot.appliesTo(7, true, 4999))
    }

    @Test fun credentialsDerivedOnlyFromCurrentRecord() {
        assertEquals(FetchStatus.STAGED, exchange.request(ticket) { url, header, etag ->
            assertTrue(url == base.subscriptionUrl && header == null && etag == slot.etag)
            result
        })
        assertTrue(mailbox.readCandidate(ticket, base)?.profileJson == body)
        assertTrue(mailbox.readCandidate(ticket, base)?.etag == result.etag)
        assertTrue(mailbox.readCandidate(ticket.copy(requestId = 456), base) == null)
        assertTrue(mailbox.readCandidate(ticket.copy(purpose = FetchPurpose.FINAL), base) == null)
        assertTrue(mailbox.readCandidate(ticket, base.copy(instanceId = "other")) == null)
        assertTrue(mailbox.readCandidate(ticket, base.copy(deviceId = "other")) == null)
        assertFalse(exchange.finish(7, 456))
        assertEquals(FetchStatus.BUSY, exchange.request(ticket) { _, _, _ -> error("unexpected fetch") })
        assertTrue(exchange.finish(7, 123))
        assertFalse(exchange.finish(7, 123))
        assertTrue(mailbox.readCandidate(ticket, base) == null)
    }

    @Test fun currentBootstrapOnlyAndNoArbitraryDestination() {
        val first = base.copy(bundleConsumed = false, bootstrapId = "c".repeat(32))
        repo.save(first)
        val start = ticket.copy(purpose = FetchPurpose.FINAL)
        assertFalse(FetchPurpose.REFRESH.accepts(first))
        assertFalse(FetchPurpose.POLL.accepts(first))
        assertEquals(FetchStatus.INVALID, exchange.request(start) { url, header, etag ->
            assertTrue(url == first.subscriptionUrl && header == first.bootstrapId && etag == null)
            SubscriptionFetchOutcome.NotModified
        })
        for (record in listOf(first.copy(token = "b".repeat(43)), first.copy(revokedOrDisabled = true),
            first.copy(subscriptionUrl = first.subscriptionUrl + "?forward"), first.copy(portalOrigin = "https://other.example.test"),
            first.copy(bootstrapId = null), first.copy(profilesPurged = true), first.copy(revision = newRevision()))) {
            repo.save(record)
            assertEquals(FetchStatus.STALE, exchange.request(start) { _, _, _ -> error("unexpected fetch") })
        }
        assertEquals(FetchStatus.INVALID, exchange.request(start.copy(requestId = -1L)) { _, _, _ -> error("unexpected fetch") })
    }

    @Test fun lostLeaseCannotCommitAfterDeathOrRestart() {
        assertEquals(FetchStatus.STAGED, exchange.request(ticket) { _, _, _ -> result })
        val restarted = server()
        assertFalse(restarted.finish(7, 123))
        assertEquals(FetchStatus.UNCHANGED, restarted.request(ticket.copy(requestId = 124)) { _, _, _ ->
            SubscriptionFetchOutcome.NotModified
        })
        assertTrue(mailbox.readCandidate(ticket, base) == null)
        assertTrue(repo.load()?.confirmed == slot && repo.load()?.candidate == null)
    }

    @Test fun expiredOfferOrDisconnectedOrReplacedProfileIsRejected() {
        for (cause in 1..3) {
            val t = ticket.copy(requestId = cause.toLong())
            assertEquals(FetchStatus.STAGED, exchange.request(t) { _, _, _ -> result })
            when (cause) {
                1 -> now += 30_000
                2 -> epoch++
                3 -> repo.replaceIfCurrent(base)
            }
            assertFalse(exchange.finish(t.revision, t.requestId))
            assertTrue(mailbox.readCandidate(t, base) == null)
        }
    }

    @Test fun cleanupKeepsTheLiveLeaseAndDeletesExpiredBodies() {
        assertEquals(FetchStatus.STAGED, exchange.request(ticket) { _, _, _ -> result })
        exchange.clearExpired()
        assertTrue(mailbox.readCandidate(ticket, base) != null)
        now += ProtectedProfileExchange.LEASE_MS
        exchange.clearExpired()
        assertTrue(mailbox.readCandidate(ticket, base) == null)
        assertFalse(exchange.finish(7, 123))
        epoch = -1
        assertEquals(FetchStatus.STALE, exchange.request(ticket) { _, _, _ -> error("dead service") })
    }

    @Test fun largeOfferRemainsOutsideBinder() {
        val large = body + " ".repeat(1024 * 1024)
        mailbox.stage(ticket, base, SubscriptionFetchOutcome.Ok(large, "header\r\ninjection"))
        val staged = requireNotNull(mailbox.readCandidate(ticket, base))
        assertTrue(staged.profileJson == large)
        assertTrue(staged.etag == null)
        assertEquals(11, VpnWire.encode(VpnSnapshot(profileRevision = ticket.revision)).size)
        server().clearExpired()
        assertTrue(mailbox.readCandidate(ticket, base) == null)
    }

    @Test fun concurrentRefreshBusyAndOldResponseCannotWin() {
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val worker = Executors.newSingleThreadExecutor()
        try {
            val request = worker.submit<FetchStatus> {
                exchange.request(ticket) { _, _, _ ->
                    entered.countDown()
                    check(resume.await(5, TimeUnit.SECONDS))
                    result
                }
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertEquals(FetchStatus.BUSY, exchange.request(ticket) { _, _, _ -> error("unexpected fetch") })
            val current = requireNotNull(repo.replaceIfCurrent(base))
            assertTrue(current.revision > 0L && current.revision != base.revision)
            assertTrue(repo.replaceIfCurrent(base.copy(candidate = slot)) == null)
            resume.countDown()
            assertEquals(FetchStatus.STALE, request.get(5, TimeUnit.SECONDS))
            assertTrue(mailbox.readCandidate(ticket, base) == null)
        } finally {
            resume.countDown()
            worker.shutdownNow()
        }
    }

    @Test fun terminal404PersistsAcrossEpochAndProcessLoss() {
        assertEquals(FetchStatus.REVOKED, exchange.request(ticket) { _, _, _ ->
            repo.replaceIfCurrent(base)
            epoch++
            SubscriptionFetchOutcome.Unavailable
        })
        assertEquals(1, stopped)
        val current = requireNotNull(repo.load())
        assertTrue(mailbox.revoked(current))
        assertEquals(FetchStatus.REVOKED, server().request(ticket.copy(revision = current.revision)) { _, _, _ ->
            error("revoked fetch")
        })
        val purged = requireNotNull(repo.replaceIfCurrent(current.purged()))
        assertTrue(purged.token.isEmpty() && purged.subscriptionUrl.isEmpty() && purged.candidate == null &&
            purged.confirmed == null && purged.previous == null && purged.needsNewBundle && purged.revokedOrDisabled)
        assertFalse(FetchPurpose.REFRESH.accepts(purged))
    }

    @Test fun aRestartedReaderMustAuthenticateTheRevocationFile() {
        val key = TestAead()
        val store = EncryptedFileStore(root.newFolder("revocation"), key)
        ProfileMailbox(store).revoke(base)
        val reader = ProfileMailbox(store)
        assertTrue(reader.revoked(base))
        assertFalse(reader.revoked(base.copy(instanceId = "second")))
        store.write("revoked.enc", byteArrayOf(-1))
        assertThrows(StorageUnavailableException::class.java) { reader.revoked(base) }
    }

    @Test fun old404NeverPurgesNewToken() {
        assertEquals(FetchStatus.STALE, exchange.request(ticket) { _, _, _ ->
            val other = "d".repeat(43)
            repo.replaceIfCurrent(base.copy(token = other, subscriptionUrl = origin + "/sub/" + other))
            SubscriptionFetchOutcome.Unavailable
        })
        assertEquals(0, stopped)
        assertFalse(mailbox.revoked(requireNotNull(repo.load())))
    }

    @Test fun failedStorageOrCorruptOfferPreservesConfirmedRecord() {
        val initial = requireNotNull(repo.load())
        cipher.locked = true
        assertEquals(FetchStatus.LOCKED, exchange.request(ticket) { _, _, _ -> error("unexpected fetch") })
        assertThrows(StorageUnavailableException::class.java) { repo.save(initial.copy(candidate = slot)) }
        cipher.locked = false
        assertTrue(repo.load() == initial)
        assertEquals(FetchStatus.STAGED, exchange.request(ticket) { _, _, _ -> result })
        val file = File(root.root, "handoff/pending.enc")
        val bytes = file.readBytes()
        assertFalse(String(bytes).contains(body))
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
        file.writeBytes(bytes)
        assertThrows(StorageUnavailableException::class.java) { mailbox.readCandidate(ticket, base) }
        assertTrue(repo.load()?.confirmed == slot)
    }

    @Test fun malformedAndNetworkFailuresDoNotStageOrOverwrite() {
        for ((cause, expected) in listOf(
            TransportError.PROTECT_UNAVAILABLE to FetchStatus.PROTECT_FAILED,
            TransportError.PHYSICAL_CHANGED to FetchStatus.NETWORK_CHANGED,
            TransportError.PHYSICAL_UNAVAILABLE to FetchStatus.NO_PHYSICAL_NETWORK,
            TransportError.TLS to FetchStatus.TLS_FAILED,
        )) {
            assertEquals(expected, exchange.request(ticket) { _, _, _ -> SubscriptionFetchOutcome.Failed("discard", cause) })
            assertEquals(cause, (expected.outcome() as SubscriptionFetchOutcome.Failed).transport)
        }
        assertEquals(FetchStatus.INVALID, exchange.request(ticket) { _, _, _ -> SubscriptionFetchOutcome.Ok("{}", null) })
        assertTrue(repo.load() == base && mailbox.readCandidate(ticket, base) == null)
    }

    @Test fun activationFailureRestoresExactlyOnePreviouslyConfirmedProfile() {
        val candidate = slot.copy(storedAtMs = 2)
        val current = base.copy(candidate = candidate)
        val attempts = mutableListOf<Boolean>()
        val error = activateProfile(current, false) { profile, rollback, exit ->
            assertFalse(exit)
            attempts += rollback
            assertTrue(profile === if (rollback) slot else candidate)
            if (rollback) null else ActivationFailure("libbox_start_failed", "errors.vpnEngineUnavailable", true)
        }
        assertNull(error)
        assertEquals(listOf(false, true), attempts)
        assertTrue(current.confirmed === slot)
        assertFalse(current.sameEnrollment(base.copy(instanceId = "other")))
        assertFalse(current.sameEnrollment(base.copy(origin = "https://other.example.test")))
        assertFalse(current.sameEnrollment(base.purged()))
    }

    @Test fun consentFailureNeverRetriesAndAlwaysOnIgnoresCandidates() {
        val current = base.copy(candidate = slot.copy(storedAtMs = 2))
        val denied = ActivationFailure(VpnSnapshot.REASON_CONSENT_REQUIRED, "errors.vpnConsentRequired")
        assertEquals(denied, activateProfile(current, false) { _, rollback, _ -> assertFalse(rollback); denied })
        assertNull(activateProfile(current, true) { profile, _, exit -> assertTrue(profile === slot); assertFalse(exit); null })
        assertEquals(VpnSnapshot.REASON_NO_CONFIRMED_PROFILE, activateProfile(current.copy(confirmed = null), true) { _, _, _ ->
            error("always-on attempted candidate")
        }?.reason)
    }

    @Test fun onlyAnExplicitExitCanUseDefaultRoutesAndFailureCanOnlyRestoreMesh() {
        val profile = slot.copy(egressAvailable = true)
        val current = base.copy(confirmed = profile, deviceKind = DeviceKind.CLIENT.wire)
        val failure = ActivationFailure("libbox_start_failed", "errors.vpnEngineUnavailable", true)
        val modes = mutableListOf<Boolean>()
        assertNull(activateProfile(current, false, useExit = true) { selected, rollback, exit ->
            assertTrue(selected === profile)
            modes += exit
            if (rollback) null else failure
        })
        assertEquals(listOf(true, false), modes)
        assertEquals(failure, activateProfile(current, false) { _, rollback, exit ->
            assertFalse(rollback || exit)
            failure
        })
        assertNotNull(activateProfile(current.copy(candidate = profile), false, useExit = true) { _, _, _ ->
            error("A pending profile cannot inherit an exit request")
        })
    }

    /** Disposable JVM keys exercise authenticated file I/O without Android Keystore. */
    private class TestAead : FileCipher {
        var locked = false
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        override fun encrypt(plaintext: ByteArray): ByteArray {
            if (locked) throw StorageUnavailableException("locked")
            val aes = Cipher.getInstance("AES/GCM/NoPadding")
            aes.init(Cipher.ENCRYPT_MODE, key)
            return aes.iv + aes.doFinal(plaintext)
        }
        override fun decrypt(ciphertext: ByteArray): ByteArray {
            if (locked) throw StorageUnavailableException("locked")
            val aes = Cipher.getInstance("AES/GCM/NoPadding")
            aes.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, ciphertext.copyOfRange(0, 12)))
            return aes.doFinal(ciphertext, 12, ciphertext.size - 12)
        }
    }
}
