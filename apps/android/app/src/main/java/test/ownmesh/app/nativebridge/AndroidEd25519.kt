// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.nativebridge

import dev.ownmesh.remote.NativeEngine
import test.ownmesh.app.BuildConfig
import test.ownmesh.app.domain.Ed25519Verify
import test.ownmesh.app.domain.JcaEd25519Verify
import test.ownmesh.app.domain.SignatureVerifierUnavailable

/** The build selects one implementation for both bootstrap and inventory. Never retry a failed signature. */
internal val AndroidEd25519: Ed25519Verify = if (BuildConfig.BUNDLED_REMOTE) NativeEd25519 else JcaEd25519Verify

private object NativeEd25519 : Ed25519Verify {
    override fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64 || message.size !in 1..1_048_576) return false
        if (!NativeEngine.ensureLoaded()) throw SignatureVerifierUnavailable()
        return try {
            when (NativeEngine.nativeVerifyEd25519(publicKey, message, signature)) {
                1 -> true
                0 -> false
                else -> throw SignatureVerifierUnavailable()
            }
        } catch (_: LinkageError) {
            throw SignatureVerifierUnavailable()
        }
    }
}
