// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

/**
 * Remote desktop rules (docs/design/09 §6.1, §6.3, 07 §3.6).
 * Requested cadence presets pace incremental FramebufferUpdateRequests; the achieved FPS is
 * always reported separately and never promised. 1.x never negotiates Continuous Updates.
 */
enum class QualityPreset(val requestedUpdatesPerSecond: Int) {
    SMOOTH(60), BALANCED(30), LOW(15),
}

enum class InputMode { TRACKPAD, TOUCH }

data class DesktopPoint(val x: Int, val y: Int)

enum class InputOwnership { VIEW_ONLY, CONTROLLING }

enum class RemoteError(val wire: String, val noticeKey: String) {
    PASSWORD_REQUIRED("password_required", "remote.error.passwordRequired"),
    VNC_AUTH_FAILED("vnc_auth_failed", "remote.error.vncAuthFailed"),
    POLICY_DENIED("policy_denied", "remote.error.policyDenied"),
    LEASE_EXPIRED("lease_expired", "remote.error.leaseExpired"),
    UNSUPPORTED_PIXEL_FORMAT("unsupported_pixel_format", "remote.error.unsupportedPixelFormat"),
    UNSUPPORTED_ENCODING("unsupported_encoding", "remote.error.unsupportedEncoding"),
    GRANT_CHANGED("grant_changed", "remote.error.grantChanged"),
    TARGET_UNAVAILABLE("target_unavailable", "remote.error.targetOffline"),
    NATIVE_UNAVAILABLE("native_unavailable", "errors.remoteNativeUnavailable"),
    SSH_KEY_UNAVAILABLE("ssh_auth_failed", "remote.error.sshKey"),
    HOST_UNVERIFIED("host_key_mismatch", "remote.error.targetUnverified"),
    NOT_CONFIGURED(RemoteCapabilities.NOT_CONFIGURED_CODE, RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY),
    TRANSPORT("transport_failed", "remote.error.transport"),
    INVALID_INPUT("invalid_input", "remote.error.invalidInput"),
    INTERNAL("internal_error", "errors.generic"),
    UNKNOWN("unknown", "errors.generic"),
    ;

    companion object {
        fun fromCode(code: String?): RemoteError = when (code?.lowercase()) {
            "password_required", "desktop_password_required" -> PASSWORD_REQUIRED
            "vnc_auth_failed", "auth_failed", "desktop_auth_failed", "invalid_credentials" -> VNC_AUTH_FAILED
            "policy_denied", "permission_denied", "guard_denied", "forbidden" -> POLICY_DENIED
            "lease_expired", "host_policy_lease_expired", "policy_lease_expired" -> LEASE_EXPIRED
            "unsupported_pixel_format", "pixel_format_rejected" -> UNSUPPORTED_PIXEL_FORMAT
            "unsupported_encoding", "encoding_rejected", "unsupported_encodings" -> UNSUPPORTED_ENCODING
            "grant_changed", "grant_revoked" -> GRANT_CHANGED
            "target_unavailable", "offline", "host_unreachable", "connection_refused" -> TARGET_UNAVAILABLE
            "native_unavailable", "engine_unavailable", "jni_unavailable" -> NATIVE_UNAVAILABLE
            "invalid_public_key", "sign_failed", "invalid_signature", "ssh_auth_failed" -> SSH_KEY_UNAVAILABLE
            "host_key_mismatch", "host_key_algorithm_disallowed", "unsupported_host_key_algorithm" -> HOST_UNVERIFIED
            "not_configured" -> NOT_CONFIGURED
            "io_error", "first_frame_timeout", "transport_failed", "transport_lost", "network", "timeout", "connection_lost",
            "ssh_dial_failed", "ssh_handshake_failed", "handshake_timeout", "handshake_failed", "channel_open_failed",
            "request_failed", "ssh_client_closed", "not_connected", "invalid_handle", "handle_stale", "engine_destroyed" -> TRANSPORT
            "invalid_input" -> INVALID_INPUT
            "internal_error" -> INTERNAL
            else -> UNKNOWN
        }
    }
}

/** A missing SSH backend is distinct from an authentication failure. */
object RemoteCapabilities {
    const val NOT_CONFIGURED_CODE = "not_configured"
    const val NOT_CONFIGURED_NOTICE_KEY = "remote.error.notConfigured"
}

enum class RemoteStage { IDLE, CONNECTING, WAITING_DESKTOP, CONNECTED, RECONNECTING, ENDED, FAILED }

data class RemoteSessionState(
    val stage: RemoteStage = RemoteStage.IDLE,
    val targetId: String? = null,
    val targetName: String? = null,
    val ownership: InputOwnership = InputOwnership.VIEW_ONLY,
    val grant: AccessGrant = AccessGrant.DENY_ALL,
    val quality: QualityPreset = QualityPreset.BALANCED,
    val inputMode: InputMode = InputMode.TRACKPAD,
    val error: RemoteError? = null,
    val errorCode: String? = null,
    val passwordPromptVisible: Boolean = false,
    val passwordSaved: Boolean = false,
    val foreground: Boolean = true,
    val nativeAvailable: Boolean = false,
    val firstFrameReceived: Boolean = false,
    val framesRendered: Long = 0,
    val connectedAtMs: Long? = null,
    val firstFrameAtMs: Long? = null,
    /** After backgrounding/reconnect, control must be taken again explicitly. */
    val controlReconfirmRequired: Boolean = false,
    val clipboardGranted: Boolean = false,
    val displayCount: Int = 0,
    val selectedDisplay: Int = 0,
    val title: String? = null,
    /** One-shot Ctrl/Alt/Shift/Super from the shortcut bar. */
    val modifiers: ModifierLatch = ModifierLatch.NONE,
) {
    val isControlling: Boolean get() = ownership == InputOwnership.CONTROLLING
    val canShowControlToggle: Boolean get() = grant.canControlRemote && stage == RemoteStage.CONNECTED
    val achievedFps: Int?
        get() {
            val start = firstFrameAtMs ?: return null
            val end = connectedAtMs ?: return null
            if (framesRendered <= 0) return null
            val elapsed = end - start
            if (elapsed <= 0) return null
            return ((framesRendered * 1000) / elapsed).toInt()
        }
}

object RemoteDesktopPolicy {
    /** Invert the centered ContentScale.Fit transform. Letterbox taps never reach the host. */
    fun desktopPoint(x: Float, y: Float, width: Int, height: Int, frameWidth: Int, frameHeight: Int): DesktopPoint? {
        if (!x.isFinite() || !y.isFinite() || minOf(width, height, frameWidth, frameHeight) <= 0) return null
        val fittedWidth = minOf(width.toDouble(), height.toDouble() * frameWidth / frameHeight)
        val fittedHeight = minOf(height.toDouble(), width.toDouble() * frameHeight / frameWidth)
        val fx = (x - (width - fittedWidth) / 2) * frameWidth / fittedWidth
        val fy = (y - (height - fittedHeight) / 2) * frameHeight / fittedHeight
        if (fx < 0 || fx >= frameWidth || fy < 0 || fy >= frameHeight) return null
        return DesktopPoint(fx.toInt(), fy.toInt())
    }

    /** View-only sessions never send pointer buttons, keys, or clipboard content. */
    fun gateInput(state: RemoteSessionState, nativeReady: Boolean): Boolean =
        state.stage == RemoteStage.CONNECTED &&
            state.ownership == InputOwnership.CONTROLLING &&
            state.grant.canControlRemote &&
            state.foreground &&
            nativeReady

    fun canTakeControl(state: RemoteSessionState): Boolean =
        state.stage == RemoteStage.CONNECTED && state.grant.canControlRemote

    fun takeControl(state: RemoteSessionState): RemoteSessionState =
        if (canTakeControl(state)) state.copy(ownership = InputOwnership.CONTROLLING, controlReconfirmRequired = false) else state

    fun releaseControl(state: RemoteSessionState): RemoteSessionState =
        state.copy(ownership = InputOwnership.VIEW_ONLY, modifiers = ModifierLatch.NONE)

    /**
     * Leaving the foreground releases input ownership (all held keys/buttons get up events in
     * the engine); resuming control requires a new explicit user tap.
     */
    fun onBackground(state: RemoteSessionState): RemoteSessionState =
        if (state.stage == RemoteStage.IDLE || state.stage == RemoteStage.ENDED) state
        else state.copy(
            foreground = false,
            ownership = InputOwnership.VIEW_ONLY,
            controlReconfirmRequired = state.grant.canControlRemote,
        )

    fun onForeground(state: RemoteSessionState): RemoteSessionState = state.copy(foreground = true)

    fun onGrantRefresh(state: RemoteSessionState, refreshedGrant: AccessGrant): RemoteSessionState {
        val normalized = refreshedGrant.normalized()
        if (!normalized.canViewRemote) {
            return state.copy(
                stage = RemoteStage.ENDED, ownership = InputOwnership.VIEW_ONLY, passwordPromptVisible = false,
                error = RemoteError.GRANT_CHANGED, errorCode = "grant_changed",
            )
        }
        return if (normalized != state.grant.normalized()) {
            state.copy(
                grant = normalized,
                ownership = if (normalized.canControlRemote) state.ownership else InputOwnership.VIEW_ONLY,
                clipboardGranted = normalized.effectiveClipboard,
            )
        } else state
    }

    fun gateClipboardSend(state: RemoteSessionState, text: String): ClipboardGate =
        PermissionPolicy.gateClipboardSend(state.grant, state.ownership == InputOwnership.CONTROLLING && state.foreground, text)

    fun gateClipboardReceive(state: RemoteSessionState): ClipboardGate =
        PermissionPolicy.gateClipboardReceive(state.grant, state.ownership == InputOwnership.CONTROLLING && state.foreground)

    fun canRetry(state: RemoteSessionState, targets: List<TargetBinding>): Boolean {
        if (!state.nativeAvailable || targets.none { it.targetId == state.targetId && it.grant.canViewRemote }) return false
        val error = state.error ?: state.errorCode?.let(::mapError)
        return when (state.stage) {
            RemoteStage.IDLE -> error == null
            RemoteStage.ENDED -> error == RemoteError.LEASE_EXPIRED
            RemoteStage.FAILED -> when (error) {
                RemoteError.TRANSPORT, RemoteError.TARGET_UNAVAILABLE, RemoteError.LEASE_EXPIRED,
                RemoteError.PASSWORD_REQUIRED, RemoteError.VNC_AUTH_FAILED, RemoteError.SSH_KEY_UNAVAILABLE -> true
                else -> false
            }
            else -> false
        }
    }

    fun mapError(code: String?): RemoteError = RemoteError.fromCode(code)

    /** Achieved FPS over the trailing window ending at [nowMs]; null until two frames exist. */
    fun achievedFps(frameTimestampsMs: List<Long>, nowMs: Long, windowMs: Long = 1000): Int? {
        if (frameTimestampsMs.size < 2) return null
        val start = maxOf(frameTimestampsMs.first(), nowMs - windowMs)
        val count = frameTimestampsMs.count { it in start..nowMs }
        if (count < 2) return 0
        return (((count - 1) * 1000.0) / (nowMs - start).coerceAtLeast(1)).toInt()
    }

    /** A reconnect or background pause requires an explicit "Continue control" before input. */
    fun afterReconnect(state: RemoteSessionState): RemoteSessionState =
        state.copy(ownership = InputOwnership.VIEW_ONLY, controlReconfirmRequired = state.grant.canControlRemote, stage = RemoteStage.RECONNECTING)
}

/**
 * Canonical RFB guard constants shared with the host-agent relay and remote-go
 * (docs/design/09 §6.1, contracts/version.json protocols.rfb_policy).
 */
object RfbGuard {
    const val SET_PIXEL_FORMAT_LENGTH = 20
    const val CONTINUOUS_UPDATES = -313
    const val ENABLE_CONTINUOUS_UPDATES_MSG = 150
    const val TEXT_EXTENSION = 0xC0A1E5CE.toInt()

    /** Raw(0), CopyRect(1), Hextile(5), Tight(7), DesktopSize(-223), ExtendedDesktopSize(-308), Fence(-312). */
    val BASE_ENCODINGS: List<Int> = listOf(0, 1, 5, 7, -223, -308, -312)

    /** 32 bpp, depth 24, little-endian, true-colour, max 255/255/255, shifts 16/8/0, zero padding. */
    val CANONICAL_PIXEL_FORMAT: ByteArray = byteArrayOf(
        0, 0, 0, 0, // message-type 0 + 3 padding bytes
        32, 24, 0, 1, // bpp, depth, big-endian flag, true-colour flag
        0, 255.toByte(), 0, 255.toByte(), 0, 255.toByte(), // red, green, blue max
        16, 8, 0, // red, green, blue shift
        0, 0, 0, // padding
    )

    fun offeredEncodings(clipboardGranted: Boolean): List<Int> =
        if (clipboardGranted) BASE_ENCODINGS + TEXT_EXTENSION else BASE_ENCODINGS

    fun isAllowedEncoding(encoding: Int, clipboardGranted: Boolean): Boolean =
        encoding in offeredEncodings(clipboardGranted)
}
