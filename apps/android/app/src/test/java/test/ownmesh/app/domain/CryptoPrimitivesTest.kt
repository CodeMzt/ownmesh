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
        val der = byteArrayOf(0x30, 0x51.toByte(), 0x02, 0x21) + r + byteArrayOf(0x02, 0x21) + s
        val p1363 = test.ownmesh.app.data.secure.EcdsaDer.toP1363(der)
        assertEquals(64, p1363.size)
        assertEquals(0x7f.toByte(), p1363[31])
        assertEquals(0x80.toByte(), p1363[32])
        assertEquals(0x11.toByte(), p1363[63])
        assertArrayEquals(ByteArray(31), p1363.copyOfRange(0, 31))
    }
}
