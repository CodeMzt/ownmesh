// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.api

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Collections
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody
import okio.Buffer
import okio.BufferedSource
import okio.Source
import okio.Timeout
import okio.buffer
import org.junit.Assert.*
import org.junit.Test
import test.ownmesh.app.domain.ApiException
import test.ownmesh.app.domain.DeviceAction
import test.ownmesh.app.domain.DeviceIntentLedger
import test.ownmesh.app.domain.DeviceWriteIntentId
import test.ownmesh.app.domain.DeviceWriteRetry
import test.ownmesh.app.domain.TransportError

/** Real loopback socket and synthetic-body tests for device write transport uncertainty. */
class DeviceWriteTransportTest {
    @Test fun bodyInterruptionAfterCommitKeepsSameKeyForReplay() = runBlocking {
        val seenKeys = Collections.synchronizedList(mutableListOf<String>())
        val server = LocalHttpServer(2) { index, head, socket ->
            seenKeys.add(requireNotNull(idempotencyKey(head)))
            if (index == 0) {
                // The server has processed enroll, but the response body is cut mid-transfer.
                val partial = "{\"ok\":true,"
                val raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" +
                    "Content-Length: 512\r\nConnection: close\r\n\r\n$partial"
                socket.getOutputStream().write(raw.toByteArray(Charsets.UTF_8))
                socket.getOutputStream().flush()
            } else {
                send(
                    socket,
                    httpResponse(
                        """{"ok":true,"device":{"id":"dev_1","name":"phone","kind":"client","status":"active"},"replay_secret_omitted":true}""",
                        extraHeaders = mapOf("Idempotent-Replayed" to "true"),
                    ),
                )
            }
        }
        try {
            val api = OwnMeshApiClient({ server.baseUrl })
            val ledger = DeviceIntentLedger()
            val scope = ledger.beginSession()
            val id = DeviceWriteIntentId("action", "dev_1", DeviceAction.ENROLL)
            val first = requireNotNull(ledger.intent(scope, id) { key ->
                api.deviceAction("dev_1", DeviceAction.ENROLL, emptyMap(), key)
            })
            val failure = try {
                first.submit()
                fail("truncated response body must not be reported as success")
                null
            } catch (e: ApiException) {
                e
            }
            assertNotNull(failure)
            assertTrue(
                "transport=${failure!!.transport}",
                failure.transport == TransportError.NETWORK || failure.transport == TransportError.TIMEOUT,
            )
            assertTrue("cause=${failure.cause}", failure.cause is IOException)
            assertTrue(first.fail(failure))
            assertTrue(first.isActive())

            val retry = requireNotNull(ledger.intent(scope, id) { key ->
                api.deviceAction("dev_1", DeviceAction.ENROLL, emptyMap(), key)
            })
            assertEquals(first.key, retry.key)
            val outcome = retry.submit()
            assertTrue(outcome.replayed)
            assertTrue(outcome.replaySecretOmitted)
            assertNull(outcome.bundle)
            assertTrue(retry.complete())
            assertEquals(listOf(first.key, first.key), seenKeys.toList())
        } finally {
            server.close()
        }
        server.assertNoError()
    }

    @Test fun bodyReadTimeoutBecomesTimeoutApiException() {
        val api = OwnMeshApiClient({ "https://admin.example.test/api/v1" })
        val request = Request.Builder().url("https://admin.example.test/api/v1/devices").build()
        val timedOutBody = object : ResponseBody() {
            override fun contentType() = "application/json".toMediaType()
            override fun contentLength(): Long = -1L
            override fun source(): BufferedSource = object : Source {
                override fun read(sink: Buffer, byteCount: Long): Long =
                    throw SocketTimeoutException("body read timed out")
                override fun timeout(): Timeout = Timeout()
                override fun close() = Unit
            }.buffer()
        }
        val response = Response.Builder()
            .request(request)
            .protocol(Protocol.HTTP_1_1)
            .code(200)
            .message("OK")
            .body(timedOutBody)
            .build()
        val error = assertThrows(ApiException::class.java) {
            api.handleResponse(response, OwnMeshApiClient.MAX_API_BYTES)
        }
        assertEquals(TransportError.TIMEOUT, error.transport)
        assertTrue(error.cause is SocketTimeoutException)
    }

    @Test fun empty204ActionResponseIsUncertainAndRetainsKey() = runBlocking {
        val seenKeys = Collections.synchronizedList(mutableListOf<String>())
        val server = LocalHttpServer(1) { _, head, socket ->
            seenKeys.add(requireNotNull(idempotencyKey(head)))
            send(socket, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        }
        try {
            val api = OwnMeshApiClient({ server.baseUrl })
            val ledger = DeviceIntentLedger()
            val scope = ledger.beginSession()
            val id = DeviceWriteIntentId("action", "dev_1", DeviceAction.ROTATE_TOKEN)
            val intent = requireNotNull(ledger.intent(scope, id) { token ->
                api.deviceAction("dev_1", DeviceAction.ROTATE_TOKEN, emptyMap(), token)
            })
            val error = try {
                intent.submit()
                fail("empty 204 action response must not be accepted as success")
                null
            } catch (e: ApiException) {
                e
            }
            assertNotNull(error)
            assertEquals(TransportError.INVALID_RESPONSE, error!!.transport)
            assertEquals(listOf(intent.key), seenKeys.toList())
            assertTrue(DeviceWriteRetry.keepKey(error))
            assertTrue(intent.fail(error))
            assertTrue(intent.isActive())
            assertEquals(intent.key, requireNotNull(ledger.intent(scope, id) { token -> token }).key)
        } finally {
            server.close()
        }
        server.assertNoError()
    }

    @Test fun empty200CreateResponseIsUncertainAndRetainsKey() = runBlocking {
        val seenKeys = Collections.synchronizedList(mutableListOf<String>())
        val server = LocalHttpServer(1) { _, head, socket ->
            seenKeys.add(requireNotNull(idempotencyKey(head)))
            send(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        }
        try {
            val api = OwnMeshApiClient({ server.baseUrl })
            val ledger = DeviceIntentLedger()
            val scope = ledger.beginSession()
            val id = DeviceWriteIntentId("create", fields = mapOf("name" to "phone", "kind" to "client", "platform" to "android"))
            val intent = requireNotNull(ledger.intent(scope, id) { token ->
                api.createDevice("phone", "client", "android", null, token)
            })
            val error = try {
                intent.submit()
                fail("empty 200 create response must not be accepted as success")
                null
            } catch (e: ApiException) {
                e
            }
            assertNotNull(error)
            assertEquals(TransportError.INVALID_RESPONSE, error!!.transport)
            assertEquals(listOf(intent.key), seenKeys.toList())
            assertTrue(DeviceWriteRetry.keepKey(error))
            assertTrue(intent.fail(error))
            assertTrue(intent.isActive())
            assertEquals(intent.key, requireNotNull(ledger.intent(scope, id) { token -> token }).key)
        } finally {
            server.close()
        }
        server.assertNoError()
    }

    @Test fun enrollSuccessWithoutBundleOrReplayMarkerIsUncertain() = runBlocking {
        val server = LocalHttpServer(1) { _, _, socket ->
            send(socket, httpResponse("""{"ok":true}"""))
        }
        try {
            val api = OwnMeshApiClient({ server.baseUrl })
            val ledger = DeviceIntentLedger()
            val scope = ledger.beginSession()
            val id = DeviceWriteIntentId("action", "dev_1", DeviceAction.ENROLL)
            val intent = requireNotNull(ledger.intent(scope, id) { token ->
                api.deviceAction("dev_1", DeviceAction.ENROLL, emptyMap(), token)
            })
            val error = try {
                intent.submit()
                fail("enroll without a bundle or replay marker must not settle the intent")
                null
            } catch (e: ApiException) {
                e
            }
            assertNotNull(error)
            assertEquals(TransportError.INVALID_RESPONSE, error!!.transport)
            assertTrue(intent.fail(error))
            assertTrue(intent.isActive())
        } finally {
            server.close()
        }
        server.assertNoError()
    }
}

private class LocalHttpServer(
    private val connections: Int,
    private val handler: (Int, String, Socket) -> Unit,
) : AutoCloseable {
    private val server = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
    private val error = AtomicReference<Throwable?>(null)
    val baseUrl: String = "http://127.0.0.1:${server.localPort}/api/v1"
    private val thread = Thread {
        try {
            repeat(connections) { index ->
                server.accept().use { socket ->
                    socket.soTimeout = 5000
                    handler(index, readRequestHead(socket), socket)
                }
            }
        } catch (t: Throwable) {
            error.set(t)
        }
    }.also { it.isDaemon = true; it.start() }

    override fun close() {
        runCatching { server.close() }
        thread.join(5000)
    }

    fun assertNoError() {
        error.get()?.let { throw AssertionError("local test server failed", it) }
    }
}

private fun readRequestHead(socket: Socket): String {
    val input = socket.getInputStream()
    val bytes = ByteArrayOutputStream()
    while (true) {
        val value = input.read()
        if (value < 0) break
        bytes.write(value)
        val buf = bytes.toByteArray()
        val n = buf.size
        if (n >= 4 && buf[n - 4] == 13.toByte() && buf[n - 3] == 10.toByte() &&
            buf[n - 2] == 13.toByte() && buf[n - 1] == 10.toByte()) {
            break
        }
    }
    val head = bytes.toString("ISO-8859-1")
    val contentLength = Regex("(?i)\\r\\ncontent-length:\\s*(\\d+)")
        .find(head)?.groupValues?.get(1)?.toIntOrNull() ?: 0
    var remaining = contentLength
    val buffer = ByteArray(1024)
    while (remaining > 0) {
        val read = input.read(buffer, 0, minOf(buffer.size, remaining))
        if (read < 0) break
        remaining -= read
    }
    return head
}

private fun idempotencyKey(head: String): String? =
    Regex("(?im)^idempotency-key:[ \\t]*(\\S+)\\s*$").find(head)?.groupValues?.get(1)

private fun httpResponse(
    body: String,
    status: String = "200 OK",
    extraHeaders: Map<String, String> = emptyMap(),
): String {
    val bytes = body.toByteArray(Charsets.UTF_8)
    return buildString {
        append("HTTP/1.1 ").append(status).append("\r\n")
        append("Content-Type: application/json\r\n")
        append("Content-Length: ").append(bytes.size).append("\r\n")
        for ((name, value) in extraHeaders) append(name).append(": ").append(value).append("\r\n")
        append("Connection: close\r\n\r\n")
        append(body)
    }
}

private fun send(socket: Socket, text: String) {
    socket.getOutputStream().write(text.toByteArray(Charsets.UTF_8))
    socket.getOutputStream().flush()
}
