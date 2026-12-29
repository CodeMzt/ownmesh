// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import test.ownmesh.app.data.secure.AndroidKeystoreFileCipher
import test.ownmesh.app.data.secure.DesktopPasswordStore
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.TargetBinding
import java.io.File
import java.security.KeyStore
import java.util.UUID

class DesktopPasswordKeystoreTest {
    @Test fun aCiphertextCannotMoveToAnotherPairingOrHost() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val alias = "ownmesh_test_" + UUID.randomUUID()
        val dir = File(context.noBackupFilesDir, alias)
        var point = ByteArray(65) { 4 }
        val store = DesktopPasswordStore(dir, { point }) { AndroidKeystoreFileCipher(alias, it) }
        val target = TargetBinding(
            "t-office", "Office", listOf("100.64.0.10"), "linux-ssh", "SHA256:fixture", 1, "a".repeat(32),
            AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, false),
        )
        fun slot(binding: TargetBinding = target, device: String = "dev-A") =
            store.slot(binding, "https://example.invalid", "test", device)
        try {
            val sample = UUID.randomUUID().toString()
            slot().save(sample)
            val first = dir.listFiles()!!.single()
            assertFalse(first.readBytes().decodeToString().contains(sample))
            assertTrue(sample == slot().read()?.decodeToString())
            assertFalse(slot(device = "dev-B").exists())
            assertFalse(slot(target.copy(targetId = "t-other")).exists())
            assertFalse(slot(target.copy(sshHostFingerprint = "SHA256:new")).exists())
            point = point.copyOf().also { it[1] = 2 }
            assertFalse(slot().exists())
            slot().save("replacement")
            val second = dir.listFiles()!!.single { it != first }
            first.copyTo(second, overwrite = true)
            assertTrue(runCatching { slot().read() }.exceptionOrNull() is StorageUnavailableException)
            store.forget("t-office")
            assertTrue(dir.listFiles()!!.isEmpty())
        } finally {
            store.forget(null)
            dir.delete()
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
        }
    }
}
