// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

/**
 * Strict parser for the OwnMesh bootstrap locator v1 (contracts/bootstrap/locator.md,
 * docs/design/09 §2.3, contracts/protocol/vectors/bootstrap.json).
 *
 * Wire format (ASCII, <= 512 bytes, exact parameter order):
 *   ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<32 lowercase hex>&f=<64 lowercase hex>
 *
 * Parsing is purely local and never touches the network. Display of the portal host and
 * fingerprint summary, and the explicit "Fetch bundle" confirmation, are driven by the
 * Onboarding form state in [test.ownmesh.app.domain.OnboardingForm].
 */
data class BootstrapLocator(
    val portalOrigin: String,
    val bootstrapId: String,
    val fingerprint: String,
) {
    /** Host shown to the user before any fetch (never includes scheme credentials or path). */
    val portalHost: String get() = Origin.host(portalOrigin)

    /** First 16 bytes of the fingerprint as eight groups of four uppercase hex digits. */
    val fingerprintSummary: String get() = Locator.fingerprintSummary(fingerprint)
}

enum class LocatorError(val code: String) {
    TOO_LONG("too_long"),
    NON_ASCII("non_ascii"),
    UNEXPECTED_CHARACTER("unexpected_character"),
    BAD_PREFIX("bad_prefix"),
    WRONG_PARAM_ORDER("wrong_param_order"),
    BAD_PERCENT_ENCODING("bad_percent_encoding"),
    NON_HTTPS_ORIGIN("non_https_origin"),
    INVALID_PORTAL_ORIGIN("invalid_portal_origin"),
    BAD_BOOTSTRAP_ID("bad_bootstrap_id"),
    BAD_FINGERPRINT("bad_fingerprint"),
}

sealed interface LocatorParseResult {
    data class Valid(val locator: BootstrapLocator) : LocatorParseResult
    data class Invalid(val error: LocatorError) : LocatorParseResult
}

object Locator {
    const val MAX_BYTES = 512
    const val PREFIX = "ownmesh://join/v1?"
    const val SCHEME_URI = "ownmesh://join/v1"

    private val UNRESERVED = BooleanArray(128).also { table ->
        for (c in 'A'..'Z') table[c.code] = true
        for (c in 'a'..'z') table[c.code] = true
        for (c in '0'..'9') table[c.code] = true
        for (c in "-._~") table[c.code] = true
    }

    private val HTTPS_ORIGIN = Regex(
        "^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[1-9][0-9]{0,4})?$",
    )
    private val LOOPBACK_HTTP_ORIGIN = Regex(
        "^http://(127\\.0\\.0\\.1|localhost|\\[::1\\])(:[1-9][0-9]{0,4})?$",
    )

    fun parse(raw: String): LocatorParseResult {
        // 1. ASCII only, then the 512-byte cap (every byte is one char once ASCII holds).
        for (ch in raw) if (ch.code > 0x7F) return LocatorParseResult.Invalid(LocatorError.NON_ASCII)
        if (raw.length > MAX_BYTES) return LocatorParseResult.Invalid(LocatorError.TOO_LONG)
        if (raw.isEmpty()) return LocatorParseResult.Invalid(LocatorError.BAD_PREFIX)

        // 2. Characters outside the locator grammar (whitespace, '#', quotes, controls...).
        //    '+' stays in the grammar check so that it is classified as bad_percent_encoding in s.
        for (ch in raw) {
            if (!isLocatorChar(ch)) return LocatorParseResult.Invalid(LocatorError.UNEXPECTED_CHARACTER)
        }

        // 3. Exact scheme/authority/path prefix: ownmesh://join/v1?
        if (!raw.startsWith(PREFIX)) return LocatorParseResult.Invalid(LocatorError.BAD_PREFIX)
        val query = raw.substring(PREFIX.length)

        // 4. Exactly s, b, f in that order; no duplicates, unknown, reordered or missing parts.
        val parts = query.split('&')
        if (parts.size != 3) return LocatorParseResult.Invalid(LocatorError.WRONG_PARAM_ORDER)
        val sParam = parts[0].removePrefix("s=")
        if (!parts[0].startsWith("s=") || !parts[1].startsWith("b=") || !parts[2].startsWith("f=")) {
            return LocatorParseResult.Invalid(LocatorError.WRONG_PARAM_ORDER)
        }
        if (sParam.isEmpty()) return LocatorParseResult.Invalid(LocatorError.WRONG_PARAM_ORDER)
        val bParam = parts[1].substring(2)
        val fParam = parts[2].substring(2)

        // 5. s: canonical percent-encoding of a canonical origin.
        val decodedBytes = decodePercentStrict(sParam)
            ?: return LocatorParseResult.Invalid(LocatorError.BAD_PERCENT_ENCODING)
        if (encodePercentCanonical(decodedBytes) != sParam) {
            return LocatorParseResult.Invalid(LocatorError.BAD_PERCENT_ENCODING)
        }
        val decoded = String(decodedBytes, Charsets.UTF_8)
        val originError = validatePortalOrigin(decoded)
        if (originError != null) return LocatorParseResult.Invalid(originError)

        // 6. b and f are fixed-length lowercase hex, never percent-encoded.
        if (!Hex.isLowerHex(bParam, 32)) return LocatorParseResult.Invalid(LocatorError.BAD_BOOTSTRAP_ID)
        if (!Hex.isLowerHex(fParam, 64)) return LocatorParseResult.Invalid(LocatorError.BAD_FINGERPRINT)

        return LocatorParseResult.Valid(BootstrapLocator(decoded, bParam, fParam))
    }

    fun build(portalOrigin: String, bootstrapId: String, fingerprint: String): String? {
        if (validatePortalOrigin(portalOrigin) != null) return null
        if (!Hex.isLowerHex(bootstrapId, 32) || !Hex.isLowerHex(fingerprint, 64)) return null
        val encoded = encodePercentCanonical(portalOrigin.toByteArray(Charsets.UTF_8))
        val uri = "$PREFIX" + "s=$encoded&b=$bootstrapId&f=$fingerprint"
        return if (uri.toByteArray(Charsets.US_ASCII).size <= MAX_BYTES) uri else null
    }

    /** First 16 bytes (32 hex chars) as eight groups of four uppercase digits, e.g. A00A-F0B8-… */
    fun fingerprintSummary(fingerprint: String): String {
        val hex = fingerprint.take(32).uppercase()
        if (hex.length < 32) return hex
        return hex.chunked(4).joinToString("-")
    }

    /** Returns null when [value] is a canonical origin; otherwise the locator error to report. */
    fun validatePortalOrigin(value: String): LocatorError? = when {
        HTTPS_ORIGIN.matches(value) -> null
        LOOPBACK_HTTP_ORIGIN.matches(value) -> null
        value.startsWith("https://") -> LocatorError.INVALID_PORTAL_ORIGIN
        value.startsWith("http://") -> LocatorError.NON_HTTPS_ORIGIN
        else -> LocatorError.INVALID_PORTAL_ORIGIN
    }

    /** Canonical origin check shared with bundle validation (portal, admin, internal, headscale). */
    fun isCanonicalOrigin(value: String): Boolean = validatePortalOrigin(value) == null

    fun isLoopbackOrigin(value: String): Boolean = value.startsWith("http://")

    private fun isLocatorChar(ch: Char): Boolean {
        if (ch.code >= 128) return false
        if (UNRESERVED[ch.code]) return true
        return ch == ':' || ch == '/' || ch == '?' || ch == '&' || ch == '=' || ch == '%' || ch == '+'
    }

    private fun decodePercentStrict(raw: String): ByteArray? {
        val out = ArrayList<Byte>(raw.length)
        var i = 0
        while (i < raw.length) {
            val ch = raw[i]
            if (ch == '%') {
                if (i + 2 >= raw.length) return null
                val hi = hexDigit(raw[i + 1])
                val lo = hexDigit(raw[i + 2])
                if (hi < 0 || lo < 0) return null
                out.add(((hi shl 4) or lo).toByte())
                i += 3
            } else {
                if (ch.code >= 128 || !UNRESERVED[ch.code]) return null
                out.add(ch.code.toByte())
                i++
            }
        }
        return out.toByteArray()
    }

    private fun encodePercentCanonical(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 3)
        val digits = "0123456789ABCDEF"
        for (byte in bytes) {
            val v = byte.toInt() and 0xFF
            if (v < 128 && UNRESERVED[v]) {
                sb.append(v.toChar())
            } else {
                sb.append('%').append(digits[v ushr 4]).append(digits[v and 0x0F])
            }
        }
        return sb.toString()
    }

    private fun hexDigit(ch: Char): Int = when (ch) {
        in '0'..'9' -> ch - '0'
        in 'a'..'f' -> ch - 'a' + 10
        in 'A'..'F' -> ch - 'A' + 10
        else -> -1
    }
}

object Origin {
    /** Host portion used for user-facing confirmation ("OwnMesh will contact <host>"). */
    fun host(origin: String): String {
        val withoutScheme = origin.substringAfter("://", origin)
        val authority = withoutScheme.substringBefore('/')
        if (authority.startsWith("[")) {
            return authority.substringBefore(']') + "]"
        }
        return authority.substringBefore(':')
    }

    fun hostWithoutPort(origin: String): String = host(origin).removePrefix("[").removeSuffix("]")
}

/**
 * Pure confirmation state for the onboarding flow (docs/design/07 §2.2, 09 §2.3):
 * scan/paste -> review portal host + fingerprint summary -> explicit "Fetch bundle" ->
 * verify bundle -> full confirmation -> store state. No network call happens before
 * [awaitingFetch] with [fetchConfirmed] set, and no state is stored before [confirmStore].
 */
data class OnboardingForm(
    val rawLocator: String = "",
    val locator: BootstrapLocator? = null,
    val locatorError: LocatorError? = null,
    val fetchConfirmed: Boolean = false,
    val fullFingerprintCopied: Boolean = false,
    val stage: Stage = Stage.INPUT,
    val errorKey: String? = null,
) {
    enum class Stage { INPUT, REVIEW_LOCATOR, FETCHING, REVIEW_BUNDLE, VERIFYING, DONE }

    /** True only after a valid locator is shown and the user explicitly taps "Fetch bundle". */
    val awaitingFetch: Boolean get() = stage == Stage.REVIEW_LOCATOR && locator != null && fetchConfirmed

    /** True only when the reviewed locator's s/b/f exactly match the parsed bundle. */
    val canStore: Boolean get() = stage == Stage.REVIEW_BUNDLE && locator != null

    companion object {
        fun input(raw: String): OnboardingForm {
            val result = Locator.parse(raw.trim())
            return when (result) {
                is LocatorParseResult.Valid -> OnboardingForm(
                    rawLocator = raw.trim(),
                    locator = result.locator,
                    stage = Stage.REVIEW_LOCATOR,
                )
                is LocatorParseResult.Invalid -> OnboardingForm(
                    rawLocator = raw.trim(),
                    locatorError = result.error,
                    stage = Stage.INPUT,
                    errorKey = "bootstrap_invalid",
                )
            }
        }
    }
}
