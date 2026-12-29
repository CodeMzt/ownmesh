// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.secure

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import dev.ownmesh.remote.SshKeyCallback
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Secure storage boundaries (docs/design/09 §1.3, §6.2).
 *
 * On Android:
 *  - pairing key: Android Keystore EC P-256, PURPOSE_SIGN, SHA256withECDSA, non-exportable;
 *  - secrets (pairing key id/label, subscription token, confirmed onboarding record):
 *    Keystore AES-256-GCM (EncryptedSharedPreferences for small values, AEAD files for
 *    profiles/snapshots);
 *  - session cookie / CSRF: memory only (re-authenticate after process death).
 *
 * Unavailable or corrupted storage (e.g. before first unlock) fails closed with
 * [StorageUnavailableException]; callers report `storage_unavailable` and never fall back to
 * plaintext.
 */
class StorageUnavailableException(message: String, cause: Throwable? = null) : Exception(message, cause)

interface SecretStore {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun remove(key: String)
}

/** Only for previews/fakes; never used for real secrets on device. */
class InMemorySecretStore : SecretStore {
    private val map = HashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) { map[key] = value }
    override fun remove(key: String) { map.remove(key) }
}

/** Small secret values in Keystore-AES-256-GCM backed EncryptedSharedPreferences. */
class AndroidSecretStore(context: Context) : SecretStore {
    private val prefs by lazy {
        try {
            val masterKey = MasterKey.Builder(context.applicationContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                context.applicationContext,
                "ownmesh_secrets",
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        } catch (e: Exception) {
            throw StorageUnavailableException("secret_store_unavailable", e)
        }
    }

    override fun getString(key: String): String? = try {
        prefs.getString(key, null)
    } catch (e: Exception) {
        throw StorageUnavailableException("secret_store_read_failed", e)
    }

    override fun putString(key: String, value: String) {
        try {
            if (!prefs.edit().putString(key, value).commit()) throw StorageUnavailableException("secret_store_write_failed")
        } catch (e: StorageUnavailableException) {
            throw e
        } catch (e: Exception) {
            throw StorageUnavailableException("secret_store_write_failed", e)
        }
    }

    override fun remove(key: String) {
        try {
            if (!prefs.edit().remove(key).commit()) throw StorageUnavailableException("secret_store_remove_failed")
        } catch (e: Exception) {
            throw StorageUnavailableException("secret_store_remove_failed", e)
        }
    }
}

/** Authenticated file encryption backed by an Android Keystore AES-256-GCM key. */
interface FileCipher {
    fun encrypt(plaintext: ByteArray): ByteArray
    fun decrypt(ciphertext: ByteArray): ByteArray
}

class AndroidKeystoreFileCipher(
    private val alias: String = "ownmesh_profile_store_v1",
    private val aad: ByteArray? = null,
) : FileCipher {
    private val keyStore: KeyStore by lazy {
        try {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        } catch (e: Exception) {
            throw StorageUnavailableException("keystore_unavailable", e)
        }
    }

    private fun key(create: Boolean): SecretKey {
        try {
            val existing = keyStore.getKey(alias, null) as? SecretKey
            if (existing != null) return existing
            // The reader of a shared file must never create or replace its writer's key.
            if (!create) throw StorageUnavailableException("keystore_key_unavailable")
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            generator.init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(true)
                    .build(),
            )
            return generator.generateKey()
        } catch (e: Exception) {
            throw StorageUnavailableException("keystore_key_unavailable", e)
        }
    }

    override fun encrypt(plaintext: ByteArray): ByteArray {
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key(create = true))
            if (aad != null) cipher.updateAAD(aad)
            val iv = cipher.iv
            val sealed = cipher.doFinal(plaintext)
            byteArrayOf(FORMAT_V1) + byteArrayOf(iv.size.toByte()) + iv + sealed
        } catch (e: StorageUnavailableException) {
            throw e
        } catch (e: Exception) {
            throw StorageUnavailableException("encrypt_failed", e)
        }
    }

    override fun decrypt(ciphertext: ByteArray): ByteArray {
        if (ciphertext.size < 3 + 12 + 16 || ciphertext[0] != FORMAT_V1) throw StorageUnavailableException("ciphertext_invalid")
        val ivLen = ciphertext[1].toInt() and 0xFF
        if (ivLen !in 12..16 || ciphertext.size < 2 + ivLen + 16) throw StorageUnavailableException("ciphertext_invalid")
        return try {
            val iv = ciphertext.copyOfRange(2, 2 + ivLen)
            val sealed = ciphertext.copyOfRange(2 + ivLen, ciphertext.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(create = false), GCMParameterSpec(128, iv))
            if (aad != null) cipher.updateAAD(aad)
            cipher.doFinal(sealed)
        } catch (e: StorageUnavailableException) {
            throw e
        } catch (e: Exception) {
            throw StorageUnavailableException("decrypt_failed", e)
        }
    }

    companion object {
        const val FORMAT_V1: Byte = 1
    }
}

/** AES-256-GCM file wrapper with atomic replace (temp file -> fsync -> rename). */
class EncryptedFileStore(
    private val directory: File,
    private val cipher: FileCipher,
) {
    fun read(name: String): ByteArray? {
        val file = File(directory, name)
        if (!file.exists()) return null
        return try {
            cipher.decrypt(file.readBytes())
        } catch (e: StorageUnavailableException) {
            throw e
        } catch (e: Exception) {
            throw StorageUnavailableException("file_read_failed", e)
        }
    }

    fun write(name: String, plaintext: ByteArray) {
        try {
            if (!directory.exists() && !directory.mkdirs()) throw StorageUnavailableException("storage_mkdir_failed")
            val sealed = cipher.encrypt(plaintext)
            val target = File(directory, name)
            val temp = File(directory, "$name.tmp")
            java.io.FileOutputStream(temp).use { out ->
                out.write(sealed)
                out.flush()
                out.fd.sync()
            }
            // Both paths share the app-private filesystem. Never unlink a confirmed
            // record if atomic replacement is unavailable or storage is full.
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: StorageUnavailableException) {
            throw e
        } catch (e: Exception) {
            throw StorageUnavailableException("file_write_failed", e)
        }
    }

    fun delete(name: String) {
        val file = File(directory, name)
        try {
            Files.deleteIfExists(file.toPath())
        } catch (_: Exception) {
            throw StorageUnavailableException("storage_delete_failed")
        }
    }

    fun exists(name: String): Boolean = File(directory, name).exists()
}

/** DER (SEQUENCE of two INTEGERs) -> IEEE P1363 (r||s, 32 bytes each) for ECDSA. */
object EcdsaDer {
    fun toP1363(der: ByteArray, size: Int = 32): ByteArray {
        var pos = 0
        if (der.size < 8 || der[pos++].toInt() and 0xFF != 0x30) throw IllegalArgumentException("der_sequence_expected")
        val (seqLen, seqStart) = readLength(der, pos)
        if (seqStart + seqLen != der.size) throw IllegalArgumentException("der_length_mismatch")
        pos = seqStart
        val out = ByteArray(size * 2)
        for (part in 0..1) {
            if (pos >= der.size || der[pos++].toInt() and 0xFF != 0x02) throw IllegalArgumentException("der_integer_expected")
            val (len, next) = readLength(der, pos)
            pos = next
            if (len <= 0 || pos + len > der.size) throw IllegalArgumentException("der_length_invalid")
            if ((der[pos].toInt() and 0x80) != 0) throw IllegalArgumentException("der_integer_negative")
            var start = pos
            val end = pos + len
            while (start < end - 1 && der[start].toInt() == 0) start++ // strip sign padding
            val valueLen = end - start
            if (valueLen > size) throw IllegalArgumentException("der_integer_too_large")
            if (valueLen == 1 && der[start].toInt() == 0) throw IllegalArgumentException("der_integer_zero")
            System.arraycopy(der, start, out, part * size + (size - valueLen), valueLen)
            pos = end
        }
        if (pos != der.size) throw IllegalArgumentException("der_trailing_bytes")
        return out
    }

    private fun readLength(der: ByteArray, pos: Int): Pair<Int, Int> {
        if (pos >= der.size) throw IllegalArgumentException("der_length_missing")
        val first = der[pos].toInt() and 0xFF
        if (first < 0x80) return first to pos + 1
        val count = first and 0x7F
        if (count == 0 || count > 2 || pos + 1 + count > der.size) throw IllegalArgumentException("der_length_invalid")
        var len = 0
        for (i in 0 until count) len = (len shl 8) or (der[pos + 1 + i].toInt() and 0xFF)
        return len to pos + 1 + count
    }
}

private val P256_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

private fun fixed32(bytes: ByteArray): ByteArray {
    if (bytes.size == 32) return bytes
    if (bytes.size == 33 && bytes[0].toInt() == 0) return bytes.copyOfRange(1, 33)
    val out = ByteArray(32)
    val copy = minOf(bytes.size, 32)
    System.arraycopy(bytes, bytes.size - copy, out, 32 - copy, copy)
    return out
}

/** Uncompressed SEC1 point: 0x04 || X(32) || Y(32). */
internal fun encodeSec1Uncompressed(pub: ECPublicKey): ByteArray =
    byteArrayOf(0x04) + fixed32(pub.w.affineX.toByteArray()) + fixed32(pub.w.affineY.toByteArray())

internal fun validateP256Digest(digest: ByteArray) {
    if (digest.size != 32) throw IllegalArgumentException("sha256_digest_required")
}

internal fun validateP256P1363(sig: ByteArray): ByteArray {
    if (sig.size != 64) throw IllegalArgumentException("p1363_length_invalid")
    val r = BigInteger(1, sig.copyOfRange(0, 32))
    val s = BigInteger(1, sig.copyOfRange(32, 64))
    if (r.signum() <= 0 || s.signum() <= 0 || r >= P256_ORDER || s >= P256_ORDER) {
        throw IllegalArgumentException("ecdsa_scalar_out_of_range")
    }
    return sig
}

/**
 * Non-exportable ECDSA P-256 SSH client key contract matching
 * packages/remote-go/internal/keystore/keystore.go (SSHKey).
 * [signSha256P1363] expects a pre-hashed 32-byte SHA-256 digest and returns
 * validated 64-byte IEEE P1363 (r||s).
 */
interface SshKeySigner : SshKeyCallback {
    val algorithm: String
    /** Explicit pairing is the only operation allowed to create a missing key. */
    fun publicKeySec1(): ByteArray
    fun deleteKey()
}

/**
 * SSH client key in Android Keystore: EC P-256, PURPOSE_SIGN, DIGEST_NONE
 * (signs pre-hashed RFC 4252 SHA-256 digests with NONEwithECDSA to avoid
 * double-hashing), distinct alias from [AndroidKeystoreSigner].
 *
 * JNI may only use the existing key. In particular, a stale handshake cannot
 * recreate an alias after local deletion or revocation.
 */
class AndroidKeystoreSshKey(private val alias: String = DEFAULT_ALIAS) : SshKeySigner {
    override val algorithm: String = ALGORITHM

    private val keyStore: KeyStore by lazy {
        try {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        } catch (e: Exception) {
            throw StorageUnavailableException("keystore_unavailable", e)
        }
    }

    @Synchronized
    private fun keyPair(create: Boolean): java.security.KeyPair {
        try {
            val existing = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            if (existing != null) {
                return java.security.KeyPair(existing.certificate.publicKey, existing.privateKey)
            }
            if (!create) throw StorageUnavailableException("ssh_key_missing")
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            generator.initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_NONE)
                    .setUserAuthenticationRequired(false)
                    .build(),
            )
            return generator.generateKeyPair()
        } catch (e: Exception) {
            throw StorageUnavailableException("ssh_key_unavailable", e)
        }
    }

    override fun publicKeySec1(): ByteArray = publicPoint(create = true)

    override fun existingPublicKeySec1(): ByteArray = publicPoint(create = false)

    private fun publicPoint(create: Boolean): ByteArray {
        val pub = keyPair(create).public as? ECPublicKey ?: throw StorageUnavailableException("ssh_key_invalid")
        return encodeSec1Uncompressed(pub)
    }

    override fun signSha256P1363(digest: ByteArray): ByteArray {
        validateP256Digest(digest)
        return try {
            val signer = Signature.getInstance("NONEwithECDSA")
            signer.initSign(keyPair(create = false).private)
            signer.update(digest)
            validateP256P1363(EcdsaDer.toP1363(signer.sign(), 32))
        } catch (e: StorageUnavailableException) {
            throw e
        } catch (e: IllegalArgumentException) {
            throw StorageUnavailableException("ssh_sign_invalid", e)
        } catch (e: Exception) {
            throw StorageUnavailableException("ssh_sign_failed", e)
        }
    }

    @Synchronized
    override fun deleteKey() {
        try {
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        } catch (e: Exception) {
            throw StorageUnavailableException("ssh_key_delete_failed", e)
        }
    }

    companion object {
        const val DEFAULT_ALIAS = "ownmesh_ssh_p256_v1"
        const val ALGORITHM = "ecdsa-sha2-nistp256"
    }
}

/**
 * Pairing key in Android Keystore: EC P-256, PURPOSE_SIGN, SHA256withECDSA, no user-auth
 * requirement, never backed up, distinct alias from the SSH client key.
 */
class AndroidKeystoreSigner(private val alias: String = "ownmesh_pairing_p256_v1") {
    private val keyStore: KeyStore by lazy {
        try {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        } catch (e: Exception) {
            throw StorageUnavailableException("keystore_unavailable", e)
        }
    }

    @Synchronized
    private fun keyPair(create: Boolean): java.security.KeyPair {
        try {
            val existing = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            if (existing != null) {
                return java.security.KeyPair(existing.certificate.publicKey, existing.privateKey)
            }
            if (!create) throw StorageUnavailableException("pairing_key_missing")
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            generator.initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(false)
                    .build(),
            )
            return generator.generateKeyPair()
        } catch (e: Exception) {
            throw StorageUnavailableException("pairing_key_unavailable", e)
        }
    }

    /** Uncompressed SEC1 point: 0x04 || X(32) || Y(32). */
    fun publicKeyUncompressed(create: Boolean = true): ByteArray {
        val pub = keyPair(create).public as? ECPublicKey ?: throw StorageUnavailableException("pairing_key_invalid")
        return encodeSec1Uncompressed(pub)
    }

    /** DER-encoded signature of SHA256withECDSA over [data]. */
    fun signDer(data: ByteArray): ByteArray {
        return try {
            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(keyPair(create = false).private)
            signer.update(data)
            signer.sign()
        } catch (e: StorageUnavailableException) {
            throw e
        } catch (e: Exception) {
            throw StorageUnavailableException("pairing_sign_failed", e)
        }
    }

    fun signP1363(data: ByteArray): ByteArray = EcdsaDer.toP1363(signDer(data))

    @Synchronized
    fun deleteKey() {
        try {
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        } catch (e: Exception) {
            throw StorageUnavailableException("pairing_key_delete_failed", e)
        }
    }

    companion object {
        /** Pairing challenge message (docs/design/09 §6.2, 04 §3.3/§5.4): exact ASCII, no trailing newline. */
        fun loginMessage(origin: String, deviceId: String, nonce: String): String =
            "OwnMesh v1\n$origin\nlogin\n$deviceId\n$nonce"

        fun registerMessage(origin: String, deviceId: String, nonce: String, sshPublicKey: String?): String {
            val base = "OwnMesh v1\n$origin\nregister\n$deviceId\n$nonce"
            return if (sshPublicKey != null) "$base\nssh-p256:$sshPublicKey" else base
        }
    }
}

/** Test-only deterministic cipher for JVM tests of the file store. */
class PlainTestCipher : FileCipher {
    private val random = SecureRandom()
    override fun encrypt(plaintext: ByteArray): ByteArray = byteArrayOf(9) + plaintext.reversedArray()
    override fun decrypt(ciphertext: ByteArray): ByteArray {
        if (ciphertext.isEmpty() || ciphertext[0] != 9.toByte()) throw StorageUnavailableException("ciphertext_invalid")
        return ciphertext.copyOfRange(1, ciphertext.size).reversedArray()
    }

    @Suppress("unused")
    private fun unusedRandom() = random.nextInt()
}
