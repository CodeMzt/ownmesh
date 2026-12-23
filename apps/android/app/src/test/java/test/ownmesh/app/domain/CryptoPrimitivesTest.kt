// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature

class CryptoPrimitivesTest {
    @Test
    fun base64UrlStrictDecodingOfVectorMaterial() {
        val doc = TestSupport.json("bootstrap.json")
        val v = doc["vectors"]!!.jsonArray[0].jsonObject
        val bundle = v["bundle"]!!.jsonObject
        val pub = bundle["authority_keys"]!!.jsonArray[0].jsonObject["public_key"]!!.jsonPrimitive.content
        val sig = bundle["signature"]!!.jsonPrimitive.content
        val pubBytes = Base64Url.decodeStrict(pub, 32)
        assertNotNull("public key should decode", pubBytes)
        assertEquals(32, pubBytes!!.size)
        val sigBytes = Base64Url.decodeStrict(sig, 64)
        assertNotNull("signature should decode", sigBytes)
        assertEquals(64, sigBytes!!.size)
        assertEquals(pub, Base64Url.encodeNoPad(pubBytes))
        assertEquals(sig, Base64Url.encodeNoPad(sigBytes))
        // Non-canonical trailing bits and std-base64 characters are rejected.
        assertEquals(null, Base64Url.decodeStrict("A".repeat(43) + "=", 32))
        assertEquals(null, Base64Url.decodeStrict(pub.dropLast(1) + "+", 32))
        assertEquals(null, Base64Url.decodeStrict("A", 0))
    }

    @Test
    fun jcaEd25519VerifiesVectorAndGeneratedSignatures() {
        val doc = TestSupport.json("bootstrap.json")
        val v = doc["vectors"]!!.jsonArray[0].jsonObject
        val bundle = v["bundle"]!!.jsonObject
        val pub = Base64Url.decodeStrict(bundle["authority_keys"]!!.jsonArray[0].jsonObject["public_key"]!!.jsonPrimitive.content, 32)!!
        val sig = Base64Url.decodeStrict(bundle["signature"]!!.jsonPrimitive.content, 64)!!
        val si = v["signing_input_without_signature"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8)
        assertEquals(v["signing_input_sha256_hex"]!!.jsonPrimitive.content, Hex.sha256Hex(si))
        assertTrue(JcaEd25519Verify.verify(pub, si, sig))
        assertTrue(!JcaEd25519Verify.verify(pub, si + " ".toByteArray(), sig))

        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val rawPub = kp.public.encoded.takeLast(32).toByteArray()
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(kp.private)
        signer.update(si)
        val generated = signer.sign()
        assertTrue(JcaEd25519Verify.verify(rawPub, si, generated))
    }

    @Test
    fun ecdsaDerToP1363NormalizesBothIntegers() {
        // DER SEQUENCE { INTEGER r=1 (with leading 0x00 sign byte), INTEGER s=0x80... }
        val r = ByteArray(33).also { it[0] = 0x00; it[32] = 0x7f }
        val s = byteArrayOf(0x00, 0x80.toByte()) + ByteArray(31) { 0x11 }
        val der = byteArrayOf(0x30, 0x46.toByte(), 0x02, 0x21) + r + byteArrayOf(0x02, 0x21) + s
        val p1363 = test.ownmesh.app.data.secure.EcdsaDer.toP1363(der)
        assertEquals(64, p1363.size)
        assertEquals(0x7f.toByte(), p1363[31])
        assertEquals(0x80.toByte(), p1363[32])
        assertEquals(0x11.toByte(), p1363[63])
        assertArrayEquals(ByteArray(31), p1363.copyOfRange(0, 31))
    }

    @Test
    fun ecdsaDerRejectsTrailingBytesNegativeAndZero() {
        val valid = byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02)
        assertEquals(64, test.ownmesh.app.data.secure.EcdsaDer.toP1363(valid).size)
        for (bad in listOf(
            valid + byteArrayOf(0x00), // trailing byte
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x02), // negative r
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x02), // zero r
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00), // zero s
            byteArrayOf(0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02), // length mismatch
        )) {
            val failed = runCatching { test.ownmesh.app.data.secure.EcdsaDer.toP1363(bad) }.isFailure
            assertTrue("expected rejection", failed)
        }
    }

    @Test
    fun p256SshEncodingAndPreHashedSignatureValidation() {
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }
        val kp = kpg.generateKeyPair()
        val sec1 = test.ownmesh.app.data.secure.encodeSec1Uncompressed(kp.public as java.security.interfaces.ECPublicKey)
        assertEquals(65, sec1.size)
        assertEquals(0x04.toByte(), sec1[0])

        val msg = "ownmesh-ssh-prehash-check".toByteArray(Charsets.UTF_8)
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(msg)
        test.ownmesh.app.data.secure.validateP256Digest(digest)
        assertTrue(runCatching { test.ownmesh.app.data.secure.validateP256Digest(ByteArray(31)) }.isFailure)

        val der = Signature.getInstance("NONEwithECDSA").run {
            initSign(kp.private)
            update(digest)
            sign()
        }
        val p1363 = test.ownmesh.app.data.secure.validateP256P1363(test.ownmesh.app.data.secure.EcdsaDer.toP1363(der, 32))
        assertEquals(64, p1363.size)
        // Cross-check the pre-hashed signature against SHA256withECDSA over the original message.
        val verified = Signature.getInstance("SHA256withECDSA").run {
            initVerify(kp.public)
            update(msg)
            verify(der)
        }
        assertTrue(verified)
        assertTrue(runCatching { test.ownmesh.app.data.secure.validateP256P1363(ByteArray(64)) }.isFailure)
        val order = java.math.BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16).toByteArray().takeLast(32).toByteArray()
        assertTrue(runCatching { test.ownmesh.app.data.secure.validateP256P1363(order + ByteArray(31) + byteArrayOf(1)) }.isFailure)
    }

    @Test
    fun pairingRegisterIncludesBoundSshPublicKeyAndRawP1363Length() {
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }
        val adminKp = kpg.generateKeyPair()
        val sshKp = kpg.generateKeyPair()
        val adminPub = Base64Url.encodeNoPad(test.ownmesh.app.data.secure.encodeSec1Uncompressed(adminKp.public as java.security.interfaces.ECPublicKey))
        val sshPub = Base64Url.encodeNoPad(test.ownmesh.app.data.secure.encodeSec1Uncompressed(sshKp.public as java.security.interfaces.ECPublicKey))
        assertEquals(87, adminPub.length)
        assertEquals(87, sshPub.length)
        assertTrue(adminPub != sshPub)

        val msg = test.ownmesh.app.data.secure.AndroidKeystoreSigner.registerMessage("https://admin.example.test", "dev_1", "nonce123", sshPub)
        assertTrue(msg.endsWith("\nssh-p256:$sshPub"))
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(adminKp.private)
            update(msg.toByteArray(Charsets.UTF_8))
            sign()
        }
        val sig = Base64Url.encodeNoPad(test.ownmesh.app.data.secure.EcdsaDer.toP1363(der, 32))
        assertEquals(86, sig.length)

        val challenge = test.ownmesh.app.ui.buildPairingChallengeBody("register", sshPub)
        assertEquals(sshPub, challenge["sshPublic"]!!.jsonPrimitive.content)
        val proof = test.ownmesh.app.ui.buildPairingRegisterBody("nonce123", adminPub, sig, sshPub, "phone")
        assertEquals("register", proof["purpose"]!!.jsonPrimitive.content)
        assertEquals(sshPub, proof["sshPublic"]!!.jsonPrimitive.content)
        assertEquals(sig, proof["signature"]!!.jsonPrimitive.content)
    }
}
