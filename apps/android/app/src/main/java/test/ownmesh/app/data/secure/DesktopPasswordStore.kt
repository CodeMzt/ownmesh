// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.secure

import test.ownmesh.app.domain.TargetBinding
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Base64

/** All calls use the same serial IO dispatcher. File names contain only public identity digests. */
internal class DesktopPasswordStore(
    private val directory: File,
    private val publicPoint: () -> ByteArray,
    private val cipher: (ByteArray) -> FileCipher = { AndroidKeystoreFileCipher("ownmesh_desktop_password_v1", it) },
) {
    private fun digest(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun id(targetId: String) = digest(targetId.encodeToByteArray())

    /** Constructing a slot never decrypts a password. The SSH handshake must succeed before read. */
    fun slot(target: TargetBinding, origin: String, instance: String, deviceId: String): Slot {
        val point = publicPoint()
        require(point.size == 65 && point.first() == 4.toByte())
        val buffer = ByteArrayOutputStream()
        DataOutputStream(buffer).use {
            it.writeInt(1)
            it.writeUTF(target.targetId)
            it.writeUTF(target.targetId) // SSH account in dial_ssh.go
            it.writeUTF(target.sshHostFingerprint)
            it.write(point)
            it.writeUTF(origin)
            it.writeUTF(instance)
            it.writeUTF(deviceId)
        }
        val aad = buffer.toByteArray()
        val name = id(target.targetId) + "." + digest(aad)
        return Slot(EncryptedFileStore(directory, cipher(aad)), name)
    }

    class Slot(private val files: EncryptedFileStore, private val name: String) {
        fun exists() = files.exists(name)
        fun read() = files.read(name)
        fun save(password: String) {
            val bytes = password.encodeToByteArray()
            try {
                files.write(name, bytes)
            } finally {
                bytes.fill(0)
            }
        }
    }

    fun forget(targetId: String?) {
        val prefix = targetId?.let { id(it) }
        removeIf { prefix == null || it == prefix }
    }

    fun retain(authorized: List<TargetBinding>) {
        if (!directory.exists()) return
        val allowed = authorized.mapTo(mutableSetOf()) { id(it.targetId) }
        removeIf { it !in allowed }
    }

    private fun removeIf(predicate: (String) -> Boolean) {
        if (!directory.exists()) return
        val files = directory.listFiles() ?: throw StorageUnavailableException("storage_list_failed")
        for (file in files) {
            if (predicate(file.name.substringBefore('.'))) Files.deleteIfExists(file.toPath())
        }
    }
}
