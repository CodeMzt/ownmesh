// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.MessageDigest

/**
 * RFC 8785-style canonical JSON for OwnMesh signed documents (contracts/README.md,
 * contracts/protocol/README.md, contracts/version.json `rfc8785-style-v1`, docs/design/09 §2.1).
 *
 * Scope (identical to packages/remote-go/internal/trust):
 *  - object keys sorted by Unicode code point (ASCII keys; String natural order = UTF-16 order,
 *    which equals code-point order for the BMP and matches RFC 8785),
 *  - no insignificant whitespace, minimal string escapes (no HTML escaping),
 *  - only integers in [-(2^53-1), 2^53-1]; floats are rejected by the strict parser.
 *
 * This is the pure-Kotlin boundary implementation consumed by JVM unit tests for canonical
 * bytes/digests; cryptographic verification of signatures is delegated to the native engine /
 * platform verifier (see BundleSignatureVerifier).
 */
class CanonicalJsonException(message: String) : Exception(message)
class StrictJsonException(val code: String) : Exception(code)

object CanonicalJson {
    const val MAX_SAFE_INT = 9_007_199_254_740_991L

    fun encode(element: JsonElement): String = buildString { write(element, this) }

    fun encodeBytes(element: JsonElement): ByteArray = encode(element).toByteArray(Charsets.UTF_8)

    private fun write(element: JsonElement, out: StringBuilder) {
        when (element) {
            is JsonNull -> out.append("null")
            is JsonPrimitive -> writePrimitive(element, out)
            is JsonArray -> {
                out.append('[')
                element.forEachIndexed { index, item ->
                    if (index > 0) out.append(',')
                    write(item, out)
                }
                out.append(']')
            }
            is JsonObject -> {
                out.append('{')
                val keys = element.keys.sorted()
                keys.forEachIndexed { index, key ->
                    if (index > 0) out.append(',')
                    writeString(key, out)
                    out.append(':')
                    write(element.getValue(key), out)
                }
                out.append('}')
            }
        }
    }

    private fun writePrimitive(value: JsonPrimitive, out: StringBuilder) {
        if (value.isString) {
            writeString(value.content, out)
            return
        }
        val boolean = when (value.content) {
            "true" -> true
            "false" -> false
            else -> null
        }
        if (boolean != null) {
            out.append(if (boolean) "true" else "false")
            return
        }
        val number = value.content.toLongOrNull()
            ?: throw CanonicalJsonException("non_integer_number")
        if (number < -MAX_SAFE_INT || number > MAX_SAFE_INT) {
            throw CanonicalJsonException("integer_out_of_safe_range")
        }
        out.append(number.toString())
    }

    private fun writeString(value: String, out: StringBuilder) {
        out.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        out.append("\\u")
                        out.append(ch.code.toString(16).padStart(4, '0'))
                    } else {
                        out.append(ch)
                    }
                }
            }
        }
        out.append('"')
    }
}

/**
 * Strict JSON parser for signed OwnMesh documents and persisted snapshots:
 * rejects duplicate object keys, floating-point numbers, lone surrogates, unescaped control
 * characters, trailing content, excessive nesting, non-safe integers and inputs over the cap.
 */
object StrictJson {
    private const val MAX_DEPTH = 32

    fun parse(text: String, maxBytes: Int = 8192): JsonElement {
        if (text.toByteArray(Charsets.UTF_8).size > maxBytes) throw StrictJsonException("too_large")
        val parser = Parser(text)
        parser.skipWhitespace()
        val value = parser.readValue(0)
        parser.skipWhitespace()
        if (!parser.atEnd()) throw StrictJsonException("trailing_content")
        return value
    }

    private class Parser(private val text: String) {
        private var pos = 0

        fun atEnd(): Boolean = pos >= text.length

        fun skipWhitespace() {
            while (pos < text.length) {
                val c = text[pos]
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++ else break
            }
        }

        fun readValue(depth: Int): JsonElement {
            if (depth > MAX_DEPTH) throw StrictJsonException("too_deep")
            if (pos >= text.length) throw StrictJsonException("unexpected_end")
            return when (val c = text[pos]) {
                '{' -> readObject(depth)
                '[' -> readArray(depth)
                '"' -> JsonPrimitive(readString())
                't' -> { expectLiteral("true"); JsonPrimitive(true) }
                'f' -> { expectLiteral("false"); JsonPrimitive(false) }
                'n' -> { expectLiteral("null"); JsonNull }
                else -> if (c == '-' || c in '0'..'9') readNumber() else throw StrictJsonException("unexpected_character")
            }
        }

        private fun readObject(depth: Int): JsonObject {
            pos++ // {
            skipWhitespace()
            val map = LinkedHashMap<String, JsonElement>()
            if (peek() == '}') { pos++; return JsonObject(map) }
            while (true) {
                skipWhitespace()
                if (peek() != '"') throw StrictJsonException("expected_key")
                val key = readString()
                if (map.containsKey(key)) throw StrictJsonException("duplicate_key")
                skipWhitespace()
                if (peek() != ':') throw StrictJsonException("expected_colon")
                pos++
                skipWhitespace()
                map[key] = readValue(depth + 1)
                skipWhitespace()
                when (peek()) {
                    ',' -> { pos++; continue }
                    '}' -> { pos++; return JsonObject(map) }
                    else -> throw StrictJsonException("expected_object_end")
                }
            }
        }

        private fun readArray(depth: Int): JsonArray {
            pos++ // [
            skipWhitespace()
            val list = ArrayList<JsonElement>()
            if (peek() == ']') { pos++; return JsonArray(list) }
            while (true) {
                skipWhitespace()
                list.add(readValue(depth + 1))
                skipWhitespace()
                when (peek()) {
                    ',' -> { pos++; continue }
                    ']' -> { pos++; return JsonArray(list) }
                    else -> throw StrictJsonException("expected_array_end")
                }
            }
        }

        private fun readString(): String {
            pos++ // opening quote
            val sb = StringBuilder()
            while (true) {
                if (pos >= text.length) throw StrictJsonException("unterminated_string")
                val c = text[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (pos >= text.length) throw StrictJsonException("unterminated_escape")
                        when (val esc = text[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                val unit = readHex4()
                                if (unit in 0xD800..0xDBFF) {
                                    if (pos + 1 >= text.length || text[pos] != '\\' || text[pos + 1] != 'u') {
                                        throw StrictJsonException("lone_surrogate")
                                    }
                                    pos += 2
                                    val low = readHex4()
                                    if (low !in 0xDC00..0xDFFF) throw StrictJsonException("lone_surrogate")
                                    sb.append(unit.toChar()).append(low.toChar())
                                } else if (unit in 0xDC00..0xDFFF) {
                                    throw StrictJsonException("lone_surrogate")
                                } else {
                                    sb.append(unit.toChar())
                                }
                            }
                            else -> throw StrictJsonException("bad_escape")
                        }
                    }
                    c.code < 0x20 -> throw StrictJsonException("control_character")
                    c.isHighSurrogate() -> {
                        if (pos >= text.length || !text[pos].isLowSurrogate()) throw StrictJsonException("lone_surrogate")
                        sb.append(c).append(text[pos++])
                    }
                    c.isLowSurrogate() -> throw StrictJsonException("lone_surrogate")
                    else -> sb.append(c)
                }
            }
        }

        private fun readHex4(): Int {
            if (pos + 4 > text.length) throw StrictJsonException("bad_unicode_escape")
            var value = 0
            repeat(4) {
                val d = Character.digit(text[pos++], 16)
                if (d < 0) throw StrictJsonException("bad_unicode_escape")
                value = value * 16 + d
            }
            return value
        }

        private fun readNumber(): JsonPrimitive {
            val start = pos
            if (peek() == '-') pos++
            if (pos >= text.length) throw StrictJsonException("bad_number")
            if (text[pos] == '0') {
                pos++
            } else if (text[pos] in '1'..'9') {
                while (pos < text.length && text[pos] in '0'..'9') pos++
            } else {
                throw StrictJsonException("bad_number")
            }
            if (pos < text.length && (text[pos] == '.' || text[pos] == 'e' || text[pos] == 'E')) {
                throw StrictJsonException("float_not_allowed")
            }
            val raw = text.substring(start, pos)
            val value = raw.toLongOrNull() ?: throw StrictJsonException("bad_number")
            if (value < -CanonicalJson.MAX_SAFE_INT || value > CanonicalJson.MAX_SAFE_INT) {
                throw StrictJsonException("integer_out_of_safe_range")
            }
            return JsonPrimitive(value)
        }

        private fun expectLiteral(literal: String) {
            if (pos + literal.length > text.length || text.substring(pos, pos + literal.length) != literal) {
                throw StrictJsonException("bad_literal")
            }
            pos += literal.length
            if (pos < text.length && (text[pos].isLetterOrDigit() || text[pos] == '_')) {
                throw StrictJsonException("bad_literal")
            }
        }

        private fun peek(): Char? = if (pos < text.length) text[pos] else null
    }
}

object Hex {
    private const val DIGITS = "0123456789abcdef"

    fun encode(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(DIGITS[v ushr 4]).append(DIGITS[v and 0x0F])
        }
        return sb.toString()
    }

    fun isLowerHex(value: String, length: Int): Boolean =
        value.length == length && value.all { it in '0'..'9' || it in 'a'..'f' }

    fun decodeLower(value: String): ByteArray? {
        if (value.length % 2 != 0) return null
        val out = ByteArray(value.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(value[i * 2], 16)
            val lo = Character.digit(value[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            if (value[i * 2].isUpperCase() || value[i * 2 + 1].isUpperCase()) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun sha256Hex(data: ByteArray): String = encode(MessageDigest.getInstance("SHA-256").digest(data))
}

/** Strict unpadded base64url helpers (RFC 4648 §5, no padding, canonical trailing bits). */
object Base64Url {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    fun decodeStrict(value: String, expectedBytes: Int? = null): ByteArray? {
        if (value.isEmpty()) return ByteArray(0)
        for (ch in value) if (ALPHABET.indexOf(ch) < 0) return null
        val rem = value.length % 4
        if (rem == 1) return null
        val outLen = (value.length / 4) * 3 + when (rem) { 2 -> 1; 3 -> 2; else -> 0 }
        if (expectedBytes != null && outLen != expectedBytes) return null
        val out = ByteArray(outLen)
        var buffer = 0
        var bits = 0
        var index = 0
        for (ch in value) {
            buffer = (buffer shl 6) or ALPHABET.indexOf(ch)
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out[index++] = ((buffer ushr bits) and 0xFF).toByte()
            }
        }
        // Canonical encoding: unused trailing bits must be zero.
        if (bits > 0 && (buffer and ((1 shl bits) - 1)) != 0) return null
        return out
    }

    fun encodeNoPad(bytes: ByteArray): String {
        val sb = StringBuilder()
        var i = 0
        while (i + 3 <= bytes.size) {
            val n = ((bytes[i].toInt() and 0xFF) shl 16) or ((bytes[i + 1].toInt() and 0xFF) shl 8) or (bytes[i + 2].toInt() and 0xFF)
            sb.append(ALPHABET[(n ushr 18) and 63]).append(ALPHABET[(n ushr 12) and 63])
                .append(ALPHABET[(n ushr 6) and 63]).append(ALPHABET[n and 63])
            i += 3
        }
        val left = bytes.size - i
        if (left == 1) {
            val n = (bytes[i].toInt() and 0xFF) shl 16
            sb.append(ALPHABET[(n ushr 18) and 63]).append(ALPHABET[(n ushr 12) and 63])
        } else if (left == 2) {
            val n = ((bytes[i].toInt() and 0xFF) shl 16) or ((bytes[i + 1].toInt() and 0xFF) shl 8)
            sb.append(ALPHABET[(n ushr 18) and 63]).append(ALPHABET[(n ushr 12) and 63]).append(ALPHABET[(n ushr 6) and 63])
        }
        return sb.toString()
    }
}
