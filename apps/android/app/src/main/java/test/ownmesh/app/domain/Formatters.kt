// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.time.Instant
import java.util.Locale

/**
 * Freshness, clock sanity and locale-aware formatting rules (docs/design/09 §1.2, 07 §4).
 * Missing samples are gaps (null), never zero.
 */
object Freshness {
    const val LIVE_STALE_AFTER_MS = 10_000L
    const val EGRESS_STALE_AFTER_MS = 8_000L
    const val INVENTORY_STALE_AFTER_MS = 45_000L
    const val INVENTORY_REFRESH_MS = 15_000L
    const val VPN_SNAPSHOT_STALE_AFTER_MS = 10_000L
    const val FUTURE_TOLERANCE_MS = 5_000L
    const val CLOCK_SKEW_HINT_MS = 60_000L

    fun isStale(fetchedAt: Instant, now: Instant, staleAfterMs: Long): Boolean =
        now.toEpochMilli() - fetchedAt.toEpochMilli() > staleAfterMs

    fun isFresh(fetchedAt: Instant, now: Instant, staleAfterMs: Long): Boolean = !isStale(fetchedAt, now, staleAfterMs)

    /** Future-dated samples are rejected rather than clamped. */
    fun isFutureDated(sampleAt: Instant, now: Instant, toleranceMs: Long = FUTURE_TOLERANCE_MS): Boolean =
        sampleAt.toEpochMilli() > now.toEpochMilli() + toleranceMs

    /** A large device-clock error produces a settings hint, not silent acceptance. */
    fun hasLargeClockSkew(serverTime: Instant?, now: Instant, thresholdMs: Long = CLOCK_SKEW_HINT_MS): Boolean {
        val server = serverTime ?: return false
        return kotlin.math.abs(server.toEpochMilli() - now.toEpochMilli()) > thresholdMs
    }

    /** Null rate/usage is a gap and renders as a dash, never as zero. */
    fun elapsedSince(fetchedAt: Instant, now: Instant): Long =
        (now.toEpochMilli() - fetchedAt.toEpochMilli()).coerceAtLeast(0)
}

object ByteFormat {
    private val UNITS = arrayOf("B", "KB", "MB", "GB", "TB", "PB")

    fun format(bytes: Long?, locale: Locale = Locale.ROOT): String {
        if (bytes == null) return "—"
        if (bytes < 0) return "—"
        if (bytes < 1024) return "$bytes B"
        var value = bytes.toDouble()
        var unit = 0
        while (value >= 1024 && unit < UNITS.size - 1) {
            value /= 1024
            unit++
        }
        return String.format(locale, "%.1f %s", value, UNITS[unit])
    }

    fun formatRate(bytesPerSecond: Long?, locale: Locale = Locale.ROOT): String =
        if (bytesPerSecond == null || bytesPerSecond < 0) "—" else "${format(bytesPerSecond, locale)}/s"
}

object RelativeTime {
    enum class Unit { SECONDS, MINUTES, HOURS, DAYS }

    data class Value(val amount: Long, val unit: Unit)

    fun since(instant: Instant?, now: Instant): Value? {
        if (instant == null) return null
        val seconds = ((now.toEpochMilli() - instant.toEpochMilli()) / 1000).coerceAtLeast(0)
        return when {
            seconds < 60 -> Value(seconds, Unit.SECONDS)
            seconds < 3600 -> Value(seconds / 60, Unit.MINUTES)
            seconds < 86_400 -> Value(seconds / 3600, Unit.HOURS)
            else -> Value(seconds / 86_400, Unit.DAYS)
        }
    }
}

object Semver {
    private val REGEX = Regex("^(\\d+)\\.(\\d+)\\.(\\d+)(?:-([0-9A-Za-z.-]+))?$")

    fun parse(value: String): Triple<Int, Int, Int>? {
        val m = REGEX.matchEntire(value.trim()) ?: return null
        return Triple(m.groupValues[1].toIntOrNull() ?: return null, m.groupValues[2].toIntOrNull() ?: return null, m.groupValues[3].toIntOrNull() ?: return null)
    }

    /** True when [version] >= [minimum]; unparsable values fail closed (false). */
    fun isAtLeast(version: String, minimum: String?): Boolean {
        if (minimum.isNullOrBlank()) return true
        val v = parse(version) ?: return false
        val m = parse(minimum) ?: return false
        return v.first > m.first ||
            (v.first == m.first && (v.second > m.second || (v.second == m.second && v.third >= m.third)))
    }
}

object Ids {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

    /** 8–128 URL-safe characters (contracts/protocol/actions.json idempotency format). */
    fun idempotencyKey(): String {
        val bytes = ByteArray(24)
        java.security.SecureRandom().nextBytes(bytes)
        val sb = StringBuilder("idem_")
        for (b in bytes) sb.append(ALPHABET[(b.toInt() and 0xFF) % ALPHABET.length])
        return sb.toString()
    }

    fun isIdempotencyKey(value: String): Boolean =
        value.length in 8..128 && value.all { it.isLetterOrDigit() || it == '_' || it == '-' }
}
