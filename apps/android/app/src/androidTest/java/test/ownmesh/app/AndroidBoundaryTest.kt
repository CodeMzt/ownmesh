// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.KeyStore
import java.security.Signature
import java.time.Instant
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import test.ownmesh.app.data.secure.AndroidKeystoreFileCipher
import test.ownmesh.app.data.secure.AndroidKeystoreSigner
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.data.secure.EncryptedFileStore
import test.ownmesh.app.data.store.EncryptedProfileRepository
import test.ownmesh.app.data.store.RecordMapper
import test.ownmesh.app.data.store.StoredProfileSlot
import test.ownmesh.app.nativebridge.AndroidEd25519
import test.ownmesh.app.domain.BundleBinding
import test.ownmesh.app.domain.BundleVerification
import test.ownmesh.app.domain.BundleVerifier
import test.ownmesh.app.domain.Locator
import test.ownmesh.app.domain.LocatorParseResult
import test.ownmesh.app.vpn.IVpnService
import test.ownmesh.app.vpn.IVpnStateListener
import test.ownmesh.app.vpn.OwnMeshVpnService
import test.ownmesh.app.data.store.FetchStatus
import test.ownmesh.app.data.store.newRevision
import test.ownmesh.app.vpn.VpnSnapshot
import test.ownmesh.app.vpn.VpnWire

/** Local fixtures only. No account, VPN permission, or network is used. */
class AndroidBoundaryTest {
    @Test
    fun signedBundleAndTamper() {
        val inst = InstrumentationRegistry.getInstrumentation()
        // Report provider capabilities only. No signature is retried with another implementation.
        val signer = runCatching { Signature.getInstance("Ed25519") }.isSuccess
        val factory = runCatching { java.security.KeyFactory.getInstance("Ed25519").provider.name }.getOrNull()
        val alias = runCatching { java.security.KeyFactory.getInstance("EdDSA") }.isSuccess
        inst.sendStatus(0, android.os.Bundle().apply {
            putString("stream", "JCA Ed25519 signature=$signer factory=$factory EdDSA=$alias\n")
        })
        val assets = inst.context.assets
        val raw = assets.open("bootstrap.json").bufferedReader().use { it.readText() }
        val vectors = Json.parseToJsonElement(raw).jsonObject.getValue("vectors").jsonArray
        assertEquals(2, vectors.size)
        for (v in vectors) {
            val locator = Locator.parse(v.jsonObject.getValue("locator").jsonPrimitive.content) as LocatorParseResult.Valid
            val bundle = v.jsonObject.getValue("canonical_signed_bundle").jsonPrimitive.content
            val binding = BundleBinding.from(locator.locator)
            val at = Instant.parse("2026-01-01T00:01:00Z")
            val verdict = BundleVerifier.verify(bundle, binding, at, AndroidEd25519)
            if (BuildConfig.BUNDLED_REMOTE) {
                if (verdict is BundleVerification.Rejected) fail("platform verification failed: ${verdict.code}")
            } else if (verdict is BundleVerification.Rejected) {
                assertEquals("bundle_signature_verifier_unavailable", verdict.code)
            }
            val wrong = binding.copy(fingerprint = "0".repeat(64))
            assertTrue(BundleVerifier.verify(bundle, wrong, at, AndroidEd25519) is BundleVerification.Rejected)
            assertTrue(BundleVerifier.verify(bundle, binding, at.plusSeconds(3600), AndroidEd25519) is BundleVerification.Rejected)
        }
    }

    @Test
    fun pairingKeyAndEncryptedStorage() {
        val id = "ownmesh_test_" + UUID.randomUUID().toString()
        val signer = AndroidKeystoreSigner(id)
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val bytes = "OwnMesh local test".toByteArray()
        try {
            assertEquals(65, signer.publicKeyUncompressed().size)
            val sig = signer.signDer(bytes)
            assertNull(store.getKey(id, null).encoded)
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(store.getCertificate(id).publicKey)
            verifier.update(bytes)
            assertTrue(verifier.verify(sig))
            assertEquals(64, signer.signP1363(bytes).size)
            val cipher = AndroidKeystoreFileCipher(id + "_profile")
            val sealed = cipher.encrypt(bytes)
            assertArrayEquals(bytes, cipher.decrypt(sealed))
            sealed[sealed.lastIndex] = (sealed.last().toInt() xor 1).toByte()
            assertThrows(StorageUnavailableException::class.java) { cipher.decrypt(sealed) }
        } finally {
            signer.deleteKey()
            store.deleteEntry(id + "_profile")
        }
    }

    @Test
    fun isolatedVpnServiceRefusesMissingProfileAndStops() {
        // An explicit test argument and a fresh emulator are required. Never touch installed profiles.
        assumeTrue(InstrumentationRegistry.getArguments().getString("ownmeshDisposable") == "true")
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        val inst = InstrumentationRegistry.getInstrumentation()
        val ctx = inst.targetContext
        assumeTrue(File(ctx.filesDir, "secrets").listFiles().isNullOrEmpty())
        val activity = inst.startActivitySync(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        val binders = LinkedBlockingQueue<IBinder>()
        val snapshots = LinkedBlockingQueue<VpnSnapshot>()
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) { binders.offer(binder) }
            override fun onServiceDisconnected(name: ComponentName) = Unit
        }
        val callback = object : IVpnStateListener.Stub() {
            override fun onSnapshot(fields: LongArray?) {
                VpnWire.decode(fields)?.let { snapshots.offer(it) }
            }
        }
        val intent = Intent(ctx, OwnMeshVpnService::class.java)
        val bound = ctx.bindService(intent, connection, Context.BIND_AUTO_CREATE)
        try {
            assertTrue(bound)
            val binder = requireNotNull(binders.poll(10, TimeUnit.SECONDS))
            assertNull(binder.queryLocalInterface("test.ownmesh.app.vpn.IVpnService"))
            val service = IVpnService.Stub.asInterface(binder)
            service.registerListener(callback)
            assertNotNull(snapshots.poll(10, TimeUnit.SECONDS))
            ctx.startForegroundService(intent)
            assertEquals(11, service.snapshot.size)
            assertEquals(FetchStatus.INVALID.wire, service.requestProfile(Int.MAX_VALUE, 1, 1))
            assertEquals(FetchStatus.STALE.wire, service.requestProfile(3, 1, 1))
            assertFalse(service.finishProfile(1, 1))
            assertFalse(service.connect(true, 0))
            assertTrue(service.connect(true, 1L))
            val preparing = requireNotNull(snapshots.poll(10, TimeUnit.SECONDS))
            assertEquals(VpnSnapshot.PREPARING, preparing.state)
            val failed = requireNotNull(snapshots.poll(10, TimeUnit.SECONDS))
            assertEquals(VpnSnapshot.FAILED, failed.state)
            assertEquals(VpnSnapshot.REASON_NO_CONFIRMED_PROFILE, failed.reason)
            assertNull(failed.connectedSinceMs)
            if (BuildConfig.BUNDLED_LIBBOX) {
                assertEquals("1.14.3", failed.engineVersion)
                if (InstrumentationRegistry.getArguments().getString("ownmeshMobileFixtures") == "true") {
                    verifyPreflightWithoutConsent(ctx, service, snapshots)
                }
            } else {
                assertNull(failed.engineVersion)
            }
            service.disconnect()
            assertEquals(VpnSnapshot.STOPPED, snapshots.poll(10, TimeUnit.SECONDS)?.state)
            service.unregisterListener(callback)
        } finally {
            if (bound) ctx.unbindService(connection)
            ctx.stopService(intent)
            inst.runOnMainSync { activity.finish() }
        }
    }

    private fun verifyPreflightWithoutConsent(
        ctx: Context,
        service: IVpnService,
        snapshots: LinkedBlockingQueue<VpnSnapshot>,
    ) {
        // Require an unprovisioned emulator. Never launch the intent or grant VPN permission.
        assertNotNull(VpnService.prepare(ctx))
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val raw = assets.open("mobile.json").bufferedReader().use { it.readText() }
        val data = Json.parseToJsonElement(raw).jsonObject
        verifyFamily(ctx, service, snapshots, data, listOf("100.64.0.11", "fd7a:115c:a1e0::11"))
        verifyFamily(ctx, service, snapshots, data.getValue("ipv4").jsonObject, listOf("100.64.0.11"))
    }

    private fun verifyFamily(
        ctx: Context,
        service: IVpnService,
        snapshots: LinkedBlockingQueue<VpnSnapshot>,
        data: JsonObject,
        addresses: List<String>,
    ) {
        val b = data.getValue("bundle").jsonObject
        val loc = Locator.parse(data.getValue("locator").jsonPrimitive.content) as LocatorParseResult.Valid
        val now = Instant.parse(b.getValue("issued_at").jsonPrimitive.content)
        val verified = BundleVerifier.verify(b.toString(), BundleBinding.from(loc.locator), now, AndroidEd25519)
        if (verified is BundleVerification.Rejected) fail("bundle rejected: " + verified.code)
        val bundle = (verified as BundleVerification.Verified).bundle
        val base = RecordMapper.fromBundle(bundle, now.toEpochMilli()).copy(adoptedAddresses = addresses)
        val repo = EncryptedProfileRepository(EncryptedFileStore(File(ctx.filesDir, "secrets"), AndroidKeystoreFileCipher()))
        assertNull(repo.load())
        try {
            val profiles = data.getValue("profiles").jsonObject
            val cases = listOf("join", "overlay", "hy2", "socks", "poll", "invalid_dns", "invalid_pin",
                "invalid_stack_missing", "invalid_stack_mixed")
            for (name in cases) {
                // Persist only the raw candidate. :vpn must rederive every network setting itself.
                val payload = if (name.startsWith("invalid_stack_")) {
                    val final = profiles.getValue("overlay").jsonObject
                    val tun = final.getValue("inbounds").jsonArray.single().jsonObject
                    val altered = if (name.endsWith("missing")) tun - "stack" else tun + ("stack" to JsonPrimitive("mixed"))
                    JsonObject(final + ("inbounds" to JsonArray(listOf(JsonObject(altered))))).toString()
                } else profiles.getValue(name).toString()
                val phase = if (name in setOf("join", "poll")) "join" else "final"
                val slot = StoredProfileSlot(phase, 1, egressAvailable = false, overlayOnly = false,
                    tunAddresses = emptyList(), routes = emptyList(), dnsServers = emptyList(), mtu = 0,
                    stateDirectory = null, rawJson = payload, storedAtMs = 0)
                val record = base.copy(candidate = slot, revision = newRevision())
                repo.save(record)
                assertNotNull(VpnService.prepare(ctx))
                ctx.startForegroundService(Intent(ctx, OwnMeshVpnService::class.java))
                assertTrue(service.connect(true, record.revision))
                assertEquals(name, VpnSnapshot.PREPARING, snapshots.poll(15, TimeUnit.SECONDS)?.state)
                val failed = requireNotNull(snapshots.poll(15, TimeUnit.SECONDS))
                assertEquals(name, VpnSnapshot.FAILED, failed.state)
                val expected = if (name == "poll" || name.startsWith("invalid_"))
                    VpnSnapshot.REASON_PROFILE_INVALID else VpnSnapshot.REASON_CONSENT_REQUIRED
                assertEquals(name, expected, failed.reason)
                assertNull(failed.connectedSinceMs)
            }
        } finally {
            repo.clear()
        }
    }
}
