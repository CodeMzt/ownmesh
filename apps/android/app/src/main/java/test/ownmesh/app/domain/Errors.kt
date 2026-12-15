// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive

/**
 * RFC 9457 `application/problem+json` model and client error catalog
 * (contracts/api/README.md, contracts/protocol/errors.json, docs/design/02 §4.4).
 * Server prose (`title`, `detail`) is never rendered; UI copy is mapped from machine codes.
 */
data class FieldError(val pointer: String?, val code: String?, val detail: String?)

data class Problem(
    val status: Int,
    val code: String,
    val type: String? = null,
    val title: String? = null,
    val detail: String? = null,
    val requestId: String? = null,
    val retryable: Boolean? = null,
    val retryAfterSeconds: Int? = null,
    val recovery: String? = null,
    val errors: List<FieldError> = emptyList(),
) {
    companion object {
        private val json = Json { ignoreUnknownKeys = true; isLenient = true }

        /** Parses a problem document; never throws. Falls back to a code derived from status. */
        fun parse(status: Int, body: String?, retryAfterHeader: String? = null): Problem {
            var code: String? = null
            var type: String? = null
            var title: String? = null
            var detail: String? = null
            var requestId: String? = null
            var retryable: Boolean? = null
            var retryAfter: Int? = null
            var recovery: String? = null
            val fieldErrors = ArrayList<FieldError>()
            if (!body.isNullOrBlank() && body.length <= 128 * 1024) {
                try {
                    val obj = json.parseToJsonElement(body) as? JsonObject
                    if (obj != null) {
                        code = obj.str("code")
                        type = obj.str("type")
                        title = obj.str("title")
                        detail = obj.str("detail")
                        requestId = obj.str("request_id")
                        recovery = obj.str("recovery")
                        retryable = (obj["retryable"] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toBooleanStrictOrNull()
                        retryAfter = (obj["retry_after_s"] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toIntOrNull()
                        (obj["errors"] as? JsonArray)?.forEach { e ->
                            val eo = e as? JsonObject ?: return@forEach
                            fieldErrors.add(FieldError(eo.str("pointer"), eo.str("code"), eo.str("detail") ?: eo.str("message")))
                        }
                    }
                } catch (_: Exception) {
                    // Non-JSON error bodies are mapped by HTTP status only (never shown raw).
                }
            }
            val resolvedCode = code?.takeIf { it.isNotBlank() } ?: defaultCodeForStatus(status)
            return Problem(
                status = status,
                code = resolvedCode,
                type = type,
                title = title,
                detail = detail,
                requestId = requestId,
                retryable = retryable,
                retryAfterSeconds = StepUpDispatcher.retryAfterSeconds(retryAfter, retryAfterHeader),
                recovery = recovery,
                errors = fieldErrors,
            )
        }

        fun defaultCodeForStatus(status: Int): String = when (status) {
            400 -> "invalid_request"
            401 -> "unauthenticated"
            403 -> "forbidden"
            404 -> "not_found"
            405 -> "method_not_allowed"
            409 -> "conflict"
            412 -> "precondition_failed"
            413 -> "payload_too_large"
            415 -> "unsupported_media_type"
            422 -> "validation_failed"
            429 -> "rate_limited"
            500 -> "internal_error"
            503 -> "unavailable"
            504 -> "headscale_timeout"
            else -> "http_$status"
        }

        private fun JsonObject.str(key: String): String? {
            val p = this[key] as? JsonPrimitive ?: return null
            return if (p.isString) p.content else null
        }
    }
}

enum class TransportError(val code: String) {
    NETWORK("network_unreachable"),
    TIMEOUT("timeout"),
    TLS("tls_failed"),
    REDIRECT_BLOCKED("redirect_blocked"),
    OVERSIZE("response_too_large"),
    INVALID_RESPONSE("invalid_response"),
    ABORTED("aborted"),
    STORAGE_UNAVAILABLE("storage_unavailable"),
    CONSENT_REQUIRED("vpn_consent_required"),
    VPN_CONFLICT("vpn_conflict"),
    PROTECT_UNAVAILABLE("protect_unavailable"),
    PHYSICAL_UNAVAILABLE("physical_network_unavailable"),
    PHYSICAL_CHANGED("physical_network_changed"),
}

class ApiException(
    val problem: Problem? = null,
    val transport: TransportError? = null,
    cause: Throwable? = null,
) : Exception(problem?.code ?: transport?.code ?: "error", cause) {
    val status: Int? get() = problem?.status
    val code: String? get() = problem?.code ?: transport?.code
}

/** Machine-code → logical i18n key catalog (resolved to string resources in the UI layer). */
object ErrorCatalog {
    fun keyFor(code: String?): String = when (code) {
        "invalid_request", "challenge_invalid" -> "errors.invalidRequest"
        "unauthenticated", "session_expired", "session_invalid" -> "errors.sessionInvalid"
        "invalid_credentials" -> "errors.wrongPassword"
        "forbidden", "action_not_allowed" -> "errors.forbidden"
        "csrf_failed", "origin_mismatch", "untrusted_proxy" -> "errors.securityCheckFailed"
        "fresh_login_required" -> "errors.freshLoginRequired"
        "step_up_failed" -> "errors.stepUpFailed"
        "permission_denied", "source_not_enrolled" -> "errors.permissionDenied"
        "bootstrap_required", "bootstrap_invalid", "join_token_invalid" -> "errors.bundleInvalid"
        "bootstrap_consumed" -> "errors.bundleConsumed"
        "not_found" -> "errors.notFound"
        "payload_too_large", "unsupported_media_type" -> "errors.invalidRequest"
        "name_taken" -> "errors.nameTaken"
        "device_state_invalid" -> "errors.deviceStateInvalid"
        "precondition_failed", "idempotency_conflict", "idempotency_in_progress", "conflict" -> "errors.preconditionFailed"
        "validation_failed" -> "errors.validationFailed"
        "rate_limited", "stream_limit_reached" -> "errors.rateLimited"
        "internal_error" -> "errors.serverError"
        "unavailable", "not_ready", "database_busy", "database_full", "headscale_unavailable",
        "egress_unavailable", "traffic_unavailable", "subscription_template_unavailable", "signing_unavailable" -> "errors.serviceUnavailable"
        "restore_quarantined" -> "errors.restoreQuarantined"
        "verifier_upgrade_failed" -> "errors.verifierUpgradeFailed"
        "maintenance_in_progress" -> "errors.maintenance"
        "headscale_timeout", "egress_timeout" -> "errors.timeout"
        "bootstrap_fetch_failed" -> "errors.bundleFetchFailed"
        "trust_anchor_mismatch", "bundle_fingerprint_mismatch", "bundle_binding_mismatch" -> "errors.trustAnchorMismatch"
        "network_unreachable", "physical_network_unavailable", "physical_network_changed" -> "errors.networkUnreachable"
        "timeout" -> "errors.timeout"
        "tls_failed" -> "errors.tlsFailed"
        "redirect_blocked" -> "errors.redirectBlocked"
        "response_too_large" -> "errors.responseTooLarge"
        "invalid_response" -> "errors.invalidResponse"
        "storage_unavailable" -> "errors.storageUnavailable"
        "vpn_consent_required", "vpn_consent_denied" -> "errors.vpnConsentRequired"
        "vpn_conflict" -> "errors.vpnConflict"
        "vpn_engine_unavailable", "native_unavailable" -> "errors.vpnEngineUnavailable"
        "aborted" -> "errors.generic"
        else -> "errors.generic"
    }

    fun keyFor(error: Throwable): String = when (error) {
        is ApiException -> keyFor(error.code)
        else -> "errors.generic"
    }
}
